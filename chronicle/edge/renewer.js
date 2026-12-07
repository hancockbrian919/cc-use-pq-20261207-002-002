import { authenticate, commitment, signed } from '../crypto.js';
import { must, word } from '../input.js';
import { forward } from '../authority/intervals.js';
import {
  buildRenewalClaim, credentialBody, deriveRenewal, renewalRecordBody
} from '../authority/renewals.js';
import { memoryStore } from './renewal-store.js';

// Station-side offline continuation. The station holds the renewal credential
// granted online and the trusted witness's pinned public key. After a restart
// it presents the pre-restart observation, a fresh post-restart observation and
// the witness's signed elapsed range, then re-derives a conservative interval
// and signs its own decision. No network or center wall clock is involved.
export function renewer({ key, id, authority, witnessPins, store = memoryStore() }) {
  word(id, 'terminal');
  must(witnessPins instanceof Map && witnessPins.size > 0, 422, 'WITNESS_PINS_REQUIRED');

  // Widen the original online decision interval by the local monotonic time
  // until the pre-restart witness observation was taken.
  function startInterval(decision, elapsedToBefore) {
    return forward(decision.interval, elapsedToBefore);
  }

  function validateHandle(handle) {
    must(handle && typeof handle === 'object', 422, 'OBJECT_EXPECTED');
    const { credential, before, start } = handle;
    authenticate(authority, 'renewal-credential', credential);
    const cred = credentialBody(credential);
    must(cred.terminal === id, 403, 'RENEWAL_TERMINAL_BINDING');
    const pin = witnessPins.get(before.body.witness);
    must(pin, 403, 'WITNESS_UNPINNED');
    authenticate(pin.publicKey, 'witness-observation', before);
    must(before.body.terminal === id && before.body.exercise === cred.exercise &&
      before.body.request === cred.request, 403, 'WITNESS_SUBJECT_MISMATCH');
    // The carried start may only widen the credential interval; in particular
    // its upper bound (the one feeding the fixed deadline) is never reduced.
    must(start.upper >= cred.start.upper, 409, 'RENEWAL_START_NARROWER');
    return { cred, pin };
  }

  async function renew(handle, chainInput) {
    must(chainInput && typeof chainInput === 'object', 422, 'OBJECT_EXPECTED');
    const { after, attestation } = chainInput;
    const { credential, before, start } = handle;
    validateHandle(handle);
    const chain = { before, after, attestation };
    const derived = deriveRenewal({ credential, chain, start, pins: witnessPins });
    const { claim, digest } = buildRenewalClaim({
      credential, chain, start, interval: derived.interval, outcome: derived.outcome
    });
    const body = {
      id: digest, terminal: id, exercise: derived.cred.exercise,
      service: derived.cred.service, request: derived.cred.request,
      credential: derived.cred.id, witness: derived.verified.witness,
      from: derived.verified.before.counter, to: derived.verified.after.counter,
      start: { lower: start.lower, upper: start.upper },
      interval: derived.interval, deadline: derived.cred.deadline,
      outcome: derived.outcome,
      before: commitment(before), after: commitment(after),
      attestation: commitment(attestation), claim: digest
    };
    const record = signed(key, 'renewal-decision', body);
    const existing = await store.load(digest);
    if (existing) {
      // The same renewal after another power loss recognises the original
      // decision rather than minting a replacement.
      return { record: existing, repeated: true, outcome: derived.outcome,
        interval: derived.interval, deadline: derived.cred.deadline };
    }
    await store.save(digest, record);
    return { record, repeated: false, outcome: derived.outcome,
      interval: derived.interval, deadline: derived.cred.deadline };
  }

  // Re-read a previously written decision and, given a brand new witness
  // observation, separately state whether the same operation can still
  // continue right now. The historical decision is passed in and never
  // rewritten; the current assessment is computed independently.
  async function checkNow(recorded, handle, chainInput) {
    renewalRecordBody(recorded);
    const fresh = deriveRenewal({
      credential: handle.credential,
      chain: { before: handle.before, after: chainInput.after, attestation: chainInput.attestation },
      start: handle.start, pins: witnessPins
    });
    return {
      decision: recorded,
      recordedOutcome: recorded.body.outcome,
      current: {
        outcome: fresh.outcome,
        canContinue: fresh.outcome === 'continued',
        interval: fresh.interval,
        deadline: fresh.cred.deadline,
        witness: fresh.verified.witness
      }
    };
  }

  // Build the signed reconciliation envelope for the center, binding the
  // terminal to the exact offline chain.
  function reconcileEnvelope(handle, chainInput, record) {
    const body = {
      terminal: id, exercise: record.body.exercise, request: record.body.request,
      credential: handle.credential, before: handle.before,
      after: chainInput.after, attestation: chainInput.attestation, record
    };
    return signed(key, 'renewal-reconcile', body);
  }

  return { startInterval, renew, checkNow, reconcileEnvelope, validateHandle };
}
