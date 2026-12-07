import { publicKey } from '../crypto.js';
import { existing, must, numeric, shape, word } from '../input.js';
import { log } from './audit.js';

export function loadWitness(db, id) {
  return existing(db.one('SELECT * FROM witnesses WHERE id=?', word(id, 'witness')),
    404, 'WITNESS_UNKNOWN');
}

export function enrollWitness(ctx, actor, body, now) {
  const { db, auditKey } = ctx;
  shape(body, ['id', 'publicKey', 'periodMs', 'maxError']);
  const id = word(body.id, 'witness');
  publicKey(body.publicKey);
  const periodMs = numeric(body.periodMs, 'periodMs', 1, 1000);
  const maxError = numeric(body.maxError, 'maxError', 1, 2000);
  must(!db.one('SELECT 1 FROM witnesses WHERE id=? OR public_key=?', id, body.publicKey),
    409, 'WITNESS_EXISTS');
  db.write('INSERT INTO witnesses(id,public_key,period_ms,max_error,enrolled) VALUES (?,?,?,?,?)',
    id, body.publicKey, periodMs, maxError, now);
  log(db, auditKey, now, actor.id, 'witness.enrolled', id, { periodMs, maxError });
  return { id, periodMs, maxError, enrolledAt: now };
}

export function disableWitness(ctx, actor, id, now) {
  const { db, auditKey } = ctx;
  const row = loadWitness(db, id);
  if (row.disabled !== null) return { id, disabledAt: row.disabled, repeated: true };
  db.write('UPDATE witnesses SET disabled=? WHERE id=?', now, id);
  log(db, auditKey, now, actor.id, 'witness.disabled', id);
  return { id, disabledAt: now, repeated: false };
}

export function witnessRoster(db) {
  return db.rows('SELECT id,public_key,period_ms,max_error,enrolled,disabled FROM witnesses ORDER BY id')
    .map(row => ({
      id: row.id, publicKey: row.public_key, periodMs: row.period_ms, maxError: row.max_error,
      enrolledAt: row.enrolled, disabledAt: row.disabled
    }));
}
