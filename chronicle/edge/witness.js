import { authenticate, encodePublic, signed } from '../crypto.js';
import { must, numeric, word } from '../input.js';
import { counterRange } from '../authority/intervals.js';

// A trusted counting witness independent of the station restart. It holds no
// wall clock: it exposes a monotonic counter that survives the station losing
// power and signs observations plus conservative elapsed ranges between two
// observations. Every observation is bound to the terminal and the operation,
// so a signature cannot be replayed onto another device or collection.
export function witness({ key, id, clock, periodMs = 1000, maxError = 250 }) {
  word(id, 'witness');
  numeric(periodMs, 'periodMs', 1, 1000);
  numeric(maxError, 'maxError', 1, 2000);
  const publicMaterial = encodePublic(key);
  const observations = new Map();
  const attestations = new Map();

  function observe({ terminal, exercise, request }) {
    word(terminal, 'terminal');
    word(exercise, 'exercise');
    word(request, 'request');
    const counter = numeric(clock(), 'counter', 0);
    const body = { witness: id, terminal, exercise, request, counter, periodMs, maxError };
    const envelope = signed(key, 'witness-observation', body);
    observations.set(counter, envelope);
    return envelope;
  }

  function attest(before, afterEnvelope) {
    const first = shapeObservation(before);
    const second = shapeObservation(afterEnvelope);
    authenticate(publicMaterial, 'witness-observation', before);
    authenticate(publicMaterial, 'witness-observation', afterEnvelope);
    must(first.witness === id && second.witness === id, 403, 'WITNESS_BINDING');
    must(first.terminal === second.terminal && first.exercise === second.exercise &&
      first.request === second.request, 403, 'WITNESS_SUBJECT_MISMATCH');
    const cached = attestations.get(second.counter);
    if (cached) return { attestation: cached, repeated: true };
    const range = counterRange(first.counter, second.counter, periodMs, maxError);
    const body = {
      witness: id, terminal: second.terminal, exercise: second.exercise, request: second.request,
      from: first.counter, to: second.counter, periodMs, maxError,
      lower: range.lower, upper: range.upper
    };
    const envelope = signed(key, 'witness-attestation', body);
    attestations.set(second.counter, envelope);
    return { attestation: envelope, repeated: false };
  }

  function shapeObservation(envelope) {
    must(envelope && typeof envelope === 'object', 422, 'OBJECT_EXPECTED');
    const body = envelope.body;
    must(body && typeof body === 'object', 422, 'OBJECT_EXPECTED');
    for (const field of ['witness', 'terminal', 'exercise', 'request']) word(body[field], field);
    numeric(body.counter, 'counter', 0);
    numeric(body.periodMs, 'periodMs', 1, 1000);
    numeric(body.maxError, 'maxError', 1, 2000);
    return body;
  }

  return { id, observe, attest };
}
