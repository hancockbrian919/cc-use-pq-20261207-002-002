import { authenticate, canonical, commitment } from '../crypto.js';
import { must } from '../input.js';
import { verdict } from './exercises.js';
import { carry, elapsed, evidenceInterval, forward, quorumEnvelope } from './intervals.js';
import {
  buildRenewalClaim, continuationOutcome, credentialBody,
  renewalRecordBody, verifyWitnessChain
} from './renewals.js';

function check(condition, kind, subject) {
  must(condition,500,'INTEGRITY_FAILURE',{kind,subject});
}

function verifySample(db,item) {
  const station=db.one('SELECT * FROM endpoints WHERE id=?',item.station);
  const envelope={body:JSON.parse(item.signed_body),signature:item.signature};
  const body=envelope.body;
  authenticate(station.public_key,'sample',envelope);
  check(body.round===item.round && body.challenge===item.challenge && body.station===item.station &&
    body.epoch===item.epoch && body.error>=station.max_error && station.domain===item.domain &&
    commitment(envelope)===item.digest,'reading_binding',item.challenge);
  const duration=elapsed(item.sent,item.received);
  const bounds=evidenceInterval(body.utc,body.error,duration);
  check(item.received<item.expires && duration<=item.max_rtt &&
    bounds.lower===item.low && bounds.upper===item.high,'reading_interval',item.challenge);
}
function verifyEstimate(db,publicMaterial,item) {
  const envelope=JSON.parse(item.envelope);
  const body=envelope.body;
  authenticate(publicMaterial,'estimate',envelope);
  check(body.round===item.round && body.epoch===item.epoch &&
    body.lower===item.low && body.upper===item.high &&
    body.quorum===item.quorum && body.maxRtt===item.max_rtt && body.maxWidth===item.max_width &&
    body.sealedAt===item.sealed && body.roundEndsAt===item.round_expiry && commitment(envelope)===item.digest &&
    item.sealed<item.round_expiry && item.expires===item.sealed+15000,'estimate_binding',item.round);
  const samples=body.evidence.map(source=>{
    const row=db.one(`SELECT c.station,c.domain,c.sent,r.received,r.low,r.high FROM readings r
      JOIN challenges c ON c.challenge=r.challenge WHERE c.round=? AND r.digest=?`,item.round,source.digest);
    check(row?.station===source.station && row.domain===source.domain && row.sent===source.sent && row.received===source.received,'estimate_evidence',item.round);
    return forward({lower:row.low,upper:row.high},elapsed(row.received,item.sealed));
  });
  check(new Set(body.evidence.map(source=>source.domain)).size===samples.length,
    'estimate_diversity',item.round);
  const envelopeBounds=quorumEnvelope(samples,item.quorum,item.max_width);
  check(envelopeBounds.ok && envelopeBounds.lower===item.low && envelopeBounds.upper===item.high,
    'estimate_interval',item.round);
}

function verifyProof(db,material,item) {
  const envelope=JSON.parse(item.envelope);
  const body=envelope.body;
  authenticate(material,'time-proof',envelope);
  const ancestor=db.one(`SELECT e.*,r.epoch FROM estimates e JOIN rounds r ON r.id=e.round
    WHERE e.round=?`,item.round);
  check(body.id===item.id && body.nonce===item.nonce && body.terminal===item.terminal &&
    body.round===item.round && body.estimate===ancestor.digest && body.epoch===ancestor.epoch &&
    item.issued<item.expires && item.expires<=ancestor.expires &&
    item.expires-item.issued===body.lifetime,'proof_binding',item.id);
  const bound=forward({lower:ancestor.low,upper:ancestor.high},elapsed(ancestor.sealed,item.issued));
  check(body.lower===bound.lower && body.upper===bound.upper,'proof_interval',item.id);
}

function verifyAccess(material,row) {
  const decision=JSON.parse(row.response);
  const evidence=JSON.parse(row.envelope).body;
  const certificate=JSON.parse(row.certificate);
  authenticate(material,'decision',certificate);
  check(canonical(certificate.body)===canonical({...decision,
    window:{starts:row.starts,ends:row.ends},approvedBy:row.approved_by}),'access_certificate',row.proof);
  check(decision.proof===row.proof && decision.exercise===row.exercise && decision.request===row.request &&
    decision.terminal===row.terminal && decision.terminal===evidence.terminal &&
    decision.service===row.service && decision.epoch===evidence.epoch &&
    decision.observedAt>=row.issued && decision.observedAt<row.expires,'access_binding',row.proof);
  const bound=forward(evidence,elapsed(row.issued,decision.observedAt));
  check(decision.interval.lower===bound.lower && decision.interval.upper===bound.upper,'access_interval',row.proof);
  check(decision.outcome===verdict(bound,row),'access_outcome',row.proof);
}

function verifyRenewalCredential(db,material,row) {
  const envelope=JSON.parse(row.envelope);
  authenticate(material,'renewal-credential',envelope);
  const body=credentialBody(envelope);
  const exercise=db.one('SELECT * FROM exercises WHERE id=?',body.exercise);
  const access=db.one('SELECT response FROM accesses WHERE exercise=? AND request=?',
    body.exercise,body.request);
  check(exercise && exercise.offline_limit!==null && body.terminal===exercise.terminal &&
    body.service===exercise.service && body.request===row.request &&
    body.deadline===row.deadline && body.issued===row.issued &&
    body.start.lower===row.start_lower && body.start.upper===row.start_upper &&
    commitment(envelope)===row.digest &&
    body.deadline===body.start.upper+exercise.offline_limit,
  'renewal_credential_binding',row.id);
  const decision=JSON.parse(access.response);
  check(body.access===decision.digest && decision.outcome==='admitted' &&
    body.start.lower===decision.interval.lower && body.start.upper===decision.interval.upper &&
    body.issued===decision.observedAt,'renewal_credential_origin',row.id);
}

function verifyOfflineRenewal(db,row) {
  const envelope=JSON.parse(row.envelope);
  const body=envelope.body;
  const terminal=db.one('SELECT public_key FROM endpoints WHERE id=?',body.terminal);
  check(terminal,'renewal_terminal',row.id);
  authenticate(terminal.public_key,'renewal-decision',envelope);
  const record=renewalRecordBody(envelope);
  const credentialRow=db.one('SELECT * FROM renewal_credentials WHERE id=?',record.credential);
  const witness=db.one('SELECT * FROM witnesses WHERE id=?',record.witness);
  check(credentialRow && witness,'renewal_record_binding',row.id);
  check(record.id===row.claim_digest && row.credential===credentialRow.id &&
    record.exercise===row.exercise && record.request===row.request &&
    record.witness===witness.id && row.witness===witness.id,
  'renewal_record_chain',row.id);
  const chain=JSON.parse(row.chain);
  check(commitment(chain.before)===record.before && commitment(chain.after)===record.after &&
    commitment(chain.attestation)===record.attestation,'renewal_chain_digest',row.id);
  const pins=new Map([[witness.id,{
    publicKey:witness.public_key,periodMs:witness.period_ms,maxError:witness.max_error
  }]]);
  const verified=verifyWitnessChain(chain,record,pins);
  check(record.from===verified.before.counter && record.to===verified.after.counter,
    'renewal_witness_counter',row.id);
  check(record.deadline===credentialRow.deadline &&
    record.start.upper>=credentialRow.start_upper,
  'renewal_record_start',row.id);
  const interval=carry(record.start,verified.range);
  check(interval.lower===record.interval.lower && interval.upper===record.interval.upper,
    'renewal_record_interval',row.id);
  const outcome=continuationOutcome(interval,credentialRow.deadline);
  check(outcome===record.outcome && outcome===row.outcome,'renewal_record_outcome',row.id);
  const { digest }=buildRenewalClaim({
    credential:JSON.parse(credentialRow.envelope),chain,start:record.start,interval,outcome
  });
  check(digest===record.claim && digest===record.id,'renewal_record_claim',row.id);
}

export function integrity(db,material) {
  check(db.rows('PRAGMA foreign_key_check').length===0,'foreign_keys','db');
  const readings=db.rows(`SELECT x.*,c.station,c.round,c.domain,c.sent,r.epoch,r.expires,r.max_rtt FROM readings x
    JOIN challenges c ON c.challenge=x.challenge JOIN rounds r ON r.id=c.round`);
  for (const row of readings) verifySample(db,row);
  const estimates=db.rows(`SELECT e.*,r.epoch,r.quorum,r.max_width,r.max_rtt,r.expires AS round_expiry FROM estimates e
    JOIN rounds r ON r.id=e.round`);
  for (const row of estimates) verifyEstimate(db,material,row);
  const proofs=db.rows('SELECT * FROM time_proofs');
  for (const row of proofs) verifyProof(db,material,row);
  const accesses=db.rows(`SELECT a.*,p.envelope,p.issued,p.expires,e.service,e.terminal,e.starts,e.ends,e.approved_by
    FROM accesses a JOIN time_proofs p ON p.id=a.proof JOIN exercises e ON e.id=a.exercise`);
  for (const row of accesses) verifyAccess(material,row);
  const credentials=db.rows('SELECT * FROM renewal_credentials');
  for (const row of credentials) verifyRenewalCredential(db,material,row);
  const renewals=db.rows('SELECT * FROM offline_renewals');
  for (const row of renewals) verifyOfflineRenewal(db,row);
  return {readings:readings.length,estimates:estimates.length,proofs:proofs.length,
    decisions:accesses.length,renewalCredentials:credentials.length,renewals:renewals.length};
}
