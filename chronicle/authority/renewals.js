import { authenticate, canonical, commitment, randomId, signed } from '../crypto.js';
import { existing, hex, must, numeric, shape, word } from '../input.js';
import { carry, counterRange, validateInterval } from './intervals.js';
import { loadWitness } from './witnesses.js';
import { log } from './audit.js';

// ---------------------------------------------------------------------------
// Renewal credentials: issued online, together with the first admitted access
// decision. One credential can only ever resume that single operation on that
// terminal; its deadline is fixed at first admission and never extended.
// ---------------------------------------------------------------------------

export function credentialBody(envelope) {
  shape(envelope, ['body', 'signature']);
  const body = shape(envelope.body,
    ['id', 'exercise', 'request', 'terminal', 'service', 'issued', 'deadline', 'start', 'access']);
  for (const field of ['id', 'access']) hex(body[field], field);
  for (const field of ['exercise', 'request', 'terminal', 'service']) word(body[field], field);
  numeric(body.issued, 'issued');
  numeric(body.deadline, 'deadline', body.issued + 1);
  validateInterval(shape(body.start, ['lower', 'upper']));
  return body;
}

export function issueRenewalCredential(ctx, row, decision) {
  const { db, authority, auditKey } = ctx;
  if (row.offline_limit === null || decision.outcome !== 'admitted') return null;
  const prior = db.one('SELECT envelope FROM renewal_credentials WHERE exercise=? AND request=?',
    row.id, decision.request);
  if (prior) return JSON.parse(prior.envelope);
  const body = {
    id: randomId(), exercise: row.id, request: decision.request, terminal: row.terminal,
    service: row.service, issued: decision.observedAt,
    deadline: decision.interval.upper + row.offline_limit,
    start: { lower: decision.interval.lower, upper: decision.interval.upper },
    access: decision.digest
  };
  const envelope = signed(authority, 'renewal-credential', body);
  db.write(`INSERT INTO renewal_credentials
    (id,exercise,request,terminal,service,issued,deadline,start_lower,start_upper,envelope,digest)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    body.id, body.exercise, body.request, body.terminal, body.service, body.issued, body.deadline,
    body.start.lower, body.start.upper, canonical(envelope), commitment(envelope));
  log(db, auditKey, body.issued, row.terminal, 'renewal.credential_issued', body.id,
    { exercise: row.id, request: body.request, deadline: body.deadline });
  return envelope;
}

// ---------------------------------------------------------------------------
// Trusted counting witness chain: two observations bound to this device and
// this operation, plus a signed conservative elapsed range between them.
// ---------------------------------------------------------------------------

function observationBody(envelope, field) {
  shape(envelope, ['body', 'signature']);
  const body = shape(envelope.body,
    ['witness', 'terminal', 'exercise', 'request', 'counter', 'periodMs', 'maxError']);
  word(body.witness, field + '.witness');
  word(body.terminal, field + '.terminal');
  word(body.exercise, field + '.exercise');
  word(body.request, field + '.request');
  numeric(body.counter, field + '.counter', 0);
  numeric(body.periodMs, field + '.periodMs', 1, 1000);
  numeric(body.maxError, field + '.maxError', 1, 2000);
  return body;
}

function attestationBody(envelope) {
  shape(envelope, ['body', 'signature']);
  const body = shape(envelope.body, ['witness', 'terminal', 'exercise', 'request',
    'from', 'to', 'periodMs', 'maxError', 'lower', 'upper']);
  for (const field of ['witness', 'terminal', 'exercise', 'request']) word(body[field], field);
  for (const field of ['from', 'to']) numeric(body[field], field, 0);
  numeric(body.periodMs, 'periodMs', 1, 1000);
  numeric(body.maxError, 'maxError', 1, 2000);
  validateInterval(shape({ lower: body.lower, upper: body.upper }, ['lower', 'upper']));
  return body;
}

// Pure verification shared by the offline station and the center. `pins` maps
// witness id to its pinned public key and declared counter parameters.
export function verifyWitnessChain(chain, subject, pins) {
  const before = observationBody(chain.before, 'before');
  const after = observationBody(chain.after, 'after');
  const attestation = attestationBody(chain.attestation);
  for (const [label, body] of [['before', before], ['after', after], ['attestation', attestation]]) {
    const pin = pins.get(body.witness);
    must(pin, 403, 'WITNESS_UNPINNED', { witness: body.witness });
    must(body.periodMs === pin.periodMs && body.maxError === pin.maxError,
      403, 'WITNESS_PARAMETER_MISMATCH', { witness: body.witness });
    authenticate(pin.publicKey,
      label === 'attestation' ? 'witness-attestation' : 'witness-observation',
      label === 'attestation' ? chain.attestation : chain[label]);
  }
  must(before.witness === after.witness && before.witness === attestation.witness,
    403, 'WITNESS_BINDING');
  for (const field of ['terminal', 'exercise', 'request']) {
    must(before[field] === subject[field] && after[field] === subject[field] &&
      attestation[field] === subject[field], 403, 'WITNESS_SUBJECT_MISMATCH', { field });
  }
  must(attestation.from === before.counter && attestation.to === after.counter &&
    after.counter >= before.counter, 403, 'WITNESS_COUNTER_MISMATCH');
  const range = counterRange(before.counter, after.counter, attestation.periodMs, attestation.maxError);
  must(range.lower === attestation.lower && range.upper === attestation.upper,
    403, 'WITNESS_RANGE_MISMATCH');
  return { witness: before.witness, before, after, attestation, range };
}

// ---------------------------------------------------------------------------
// Offline continuation decision. The carried interval is the start interval
// widened by the witness elapsed range. The fixed deadline decides whether the
// same operation may continue, must wait for confirmation, or has ended.
// ---------------------------------------------------------------------------

export function continuationOutcome(interval, deadline) {
  if (interval.lower >= deadline) return 'ended';
  if (interval.upper >= deadline) return 'pending_confirmation';
  return 'continued';
}

export function renewalRecordBody(envelope) {
  shape(envelope, ['body', 'signature']);
  const body = shape(envelope.body, ['id', 'terminal', 'exercise', 'service', 'request',
    'credential', 'witness', 'from', 'to', 'start', 'interval', 'deadline', 'outcome',
    'before', 'after', 'attestation', 'claim']);
  for (const field of ['id', 'credential', 'before', 'after', 'attestation', 'claim']) {
    hex(body[field], field);
  }
  for (const field of ['terminal', 'exercise', 'service', 'request', 'witness']) word(body[field], field);
  for (const field of ['from', 'to']) numeric(body[field], field, 0);
  numeric(body.deadline, 'deadline');
  validateInterval(shape(body.start, ['lower', 'upper']));
  validateInterval(shape(body.interval, ['lower', 'upper']));
  must(['continued', 'pending_confirmation', 'ended'].includes(body.outcome),
    422, 'INVALID_RENEWAL_OUTCOME');
  return body;
}

export function buildRenewalClaim({ credential, chain, start, interval, outcome }) {
  const claim = {
    credential: commitment(credential),
    before: commitment(chain.before),
    after: commitment(chain.after),
    attestation: commitment(chain.attestation),
    start: { lower: start.lower, upper: start.upper },
    interval: { lower: interval.lower, upper: interval.upper },
    outcome
  };
  return { claim, digest: commitment(claim) };
}

// Re-derive the decision a station must have reached; used by the station to
// sign and by the center to recompute. Never trusts the station's own outcome.
export function deriveRenewal({ credential, chain, start, pins }) {
  const cred = credentialBody(credential);
  const verified = verifyWitnessChain(chain, cred, pins);
  validateInterval(start);
  // A carried start may only widen the credential interval; widening can never
  // reduce its upper bound, so it cannot grant extra offline time past the
  // fixed deadline.
  must(start.upper >= cred.start.upper, 409, 'RENEWAL_START_NARROWER');
  const interval = carry(start, verified.range);
  const outcome = continuationOutcome(interval, cred.deadline);
  return { cred, verified, interval, outcome };
}

// ---------------------------------------------------------------------------
// Center reconciliation after connectivity returns. Verifies the whole offline
// handling chain and distinguishes a legitimate continuation from an attempt
// to reuse a credential to start a different collection.
// ---------------------------------------------------------------------------

export function reconcile(ctx, actor, input, at) {
  const { db, authorityPublic, auditKey } = ctx;
  shape(input, ['body', 'signature']);
  const body = shape(input.body,
    ['terminal', 'exercise', 'request', 'credential', 'before', 'after', 'attestation', 'record']);
  word(body.terminal, 'terminal');
  must(body.terminal === actor.id, 403, 'TERMINAL_BINDING');
  authenticate(actor.public_key, 'renewal-reconcile', input);
  const exercise = existing(db.one('SELECT * FROM exercises WHERE id=?', word(body.exercise, 'exercise')),
    404, 'EXERCISE_UNKNOWN');
  must(exercise.terminal === actor.id, 404, 'EXERCISE_UNKNOWN');

  authenticate(authorityPublic, 'renewal-credential', body.credential);
  const cred = credentialBody(body.credential);
  const stored = existing(db.one('SELECT * FROM renewal_credentials WHERE id=?', cred.id),
    404, 'RENEWAL_CREDENTIAL_UNKNOWN');
  must(stored.envelope === canonical(body.credential) &&
    stored.digest === commitment(body.credential), 409, 'RENEWAL_CREDENTIAL_MISMATCH');
  // A credential is bound to exactly one operation on one terminal. Presenting
  // it for another exercise or request is treated as starting a new collection
  // on an old credential, not as a continuation.
  must(cred.exercise === body.exercise && cred.request === body.request &&
    cred.terminal === body.terminal && exercise.service === cred.service,
    409, 'RENEWAL_SCOPE_MISMATCH');

  const witnessRow = loadWitness(db, body.before.body.witness);
  const pins = new Map([[witnessRow.id, {
    publicKey: witnessRow.public_key, periodMs: witnessRow.period_ms, maxError: witnessRow.max_error
  }]]);
  const chain = { before: body.before, after: body.after, attestation: body.attestation };
  const recordEnvelope = body.record;
  authenticate(actor.public_key, 'renewal-decision', recordEnvelope);
  const record = renewalRecordBody(recordEnvelope);
  must(record.terminal === body.terminal && record.exercise === body.exercise &&
    record.request === body.request && record.credential === cred.id &&
    record.witness === witnessRow.id, 409, 'RENEWAL_RECORD_BINDING');

  const derived = deriveRenewal({
    credential: body.credential, chain,
    start: { lower: record.start.lower, upper: record.start.upper }, pins
  });
  must(record.interval.lower === derived.interval.lower &&
    record.interval.upper === derived.interval.upper &&
    record.outcome === derived.outcome && record.deadline === cred.deadline &&
    record.from === derived.verified.before.counter &&
    record.to === derived.verified.after.counter &&
    record.before === commitment(body.before) &&
    record.after === commitment(body.after) &&
    record.attestation === commitment(body.attestation), 409, 'RENEWAL_RECORD_MISMATCH');
  const { digest } = buildRenewalClaim({
    credential: body.credential, chain, start: record.start,
    interval: derived.interval, outcome: derived.outcome
  });
  must(record.id === digest && record.claim === digest, 409, 'RENEWAL_CLAIM_MISMATCH');

  const previous = db.one('SELECT * FROM offline_renewals WHERE claim_digest=?', digest);
  if (previous) {
    return renewalView(previous, cred, witnessRow, true);
  }
  const id = randomId();
  db.write(`INSERT INTO offline_renewals
    (id,credential,exercise,request,witness,outcome,claim_digest,envelope,chain,observed)
    VALUES (?,?,?,?,?,?,?,?,?,?)`,
    id, cred.id, body.exercise, body.request, witnessRow.id, derived.outcome, digest,
    canonical(recordEnvelope), canonical(chain), at);
  log(db, auditKey, at, actor.id, 'renewal.reconciled', id, {
    exercise: body.exercise, request: body.request, witness: witnessRow.id,
    outcome: derived.outcome, withinTerm: derived.interval.upper < cred.deadline
  });
  return renewalView(db.one('SELECT * FROM offline_renewals WHERE id=?', id), cred, witnessRow, false);
}

function renewalView(row, cred, witnessRow, repeated) {
  const record = JSON.parse(row.envelope).body;
  return {
    id: row.id, repeated, exercise: row.exercise, request: row.request,
    terminal: cred.terminal, witness: witnessRow.id, witnessDisabled: witnessRow.disabled !== null,
    outcome: row.outcome, deadline: cred.deadline, interval: record.interval,
    withinTerm: record.interval.upper < cred.deadline,
    newCollectionRejected: false, observedAt: row.observed
  };
}

export function renewalHistory(ctx, exerciseId, limit = 50, after = '') {
  existing(ctx.db.one('SELECT 1 FROM exercises WHERE id=?', word(exerciseId, 'exercise')),
    404, 'EXERCISE_UNKNOWN');
  numeric(limit, 'limit', 1, 100);
  if (after !== '') word(after, 'after');
  return ctx.db.rows(`SELECT r.*, c.deadline FROM offline_renewals r
    JOIN renewal_credentials c ON c.id=r.credential
    WHERE r.exercise=? AND r.request>? ORDER BY r.request, r.id LIMIT ?`,
    exerciseId, after, limit).map(row => ({
      id: row.id, exercise: row.exercise, request: row.request, witness: row.witness,
      outcome: row.outcome, deadline: row.deadline, observedAt: row.observed,
      record: JSON.parse(row.envelope)
    }));
}
