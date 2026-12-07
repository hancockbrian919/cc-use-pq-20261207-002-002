import { authenticate, canonical, commitment, signed } from '../crypto.js';
import { existing, must, numeric, shape, timestamp, word } from '../input.js';
import { endpoint } from './registry.js';
import { log } from './audit.js';
import { inspectProof, proofBody } from './proofs.js';
import { issueRenewalCredential } from './renewals.js';

function load(db,id) {
  return existing(db.one('SELECT * FROM exercises WHERE id=?',word(id,'exercise')),404,'EXERCISE_UNKNOWN');
}
function view(row) {
  const status=row.revoked_by?'revoked':row.approved_by?'approved':'pending';
  return {id:row.id,terminal:row.terminal,service:row.service,starts:row.starts,ends:row.ends,
    requestedBy:row.author,approvedBy:row.approved_by,revokedBy:row.revoked_by,
    offlineLimit:row.offline_limit,status};
}
export function exerciseStatus(ctx,id) {
  return view(load(ctx.db,id));
}

export function propose(ctx,actor,input,at) {
  const {db,auditKey}=ctx;
  shape(input,['id','terminal','service','starts','ends'],['offlineLimit']);
  const id=word(input.id,'exercise');
  const terminal=endpoint(db,input.terminal,'terminal');
  must(terminal.disabled===null,409,'TERMINAL_DISABLED');
  const service=word(input.service,'service');
  const starts=timestamp(input.starts,'starts');
  const ends=timestamp(input.ends,'ends');
  must(ends>starts && ends-starts<=3600000,422,'INVALID_EXERCISE_WINDOW');
  let offlineLimit=null;
  if(input.offlineLimit!==undefined){
    offlineLimit=numeric(input.offlineLimit,'offlineLimit',1,3600000);
  }
  must(!db.one('SELECT 1 FROM exercises WHERE id=?',id),409,'EXERCISE_EXISTS');
  db.write(`INSERT INTO exercises(id,terminal,service,starts,ends,author,created,offline_limit)
    VALUES (?,?,?,?,?,?,?,?)`,id,terminal.id,service,starts,ends,actor.id,at,offlineLimit);
  log(db,auditKey,at,actor.id,'exercise.proposed',id,
    {terminal:terminal.id,service,starts,ends,offlineLimit});
  return view(load(db,id));
}

export function approve(ctx,actor,id,at) {
  const {db,auditKey}=ctx;
  const row=load(db,id);
  must(row.revoked_by===null,409,'EXERCISE_REVOKED');
  if (row.approved_by) {
    must(row.approved_by===actor.id,409,'EXERCISE_ALREADY_APPROVED');
    return {...view(row),repeated:true};
  }
  endpoint(db,row.terminal,'terminal');
  db.write('UPDATE exercises SET approved_by=? WHERE id=?',actor.id,id);
  log(db,auditKey,at,actor.id,'exercise.approved',id);
  return {...view(load(db,id)),repeated:false};
}

export function revoke(ctx,actor,id,at) {
  const {db,auditKey}=ctx;
  const row=load(db,id);
  if (row.revoked_by) return {...view(row),repeated:true};
  db.write('UPDATE exercises SET revoked_by=? WHERE id=?',actor.id,id);
  log(db,auditKey,at,actor.id,'exercise.revoked',id);
  return {...view(load(db,id)),repeated:false};
}

export function verdict(interval,row) {
  if (interval.upper<row.starts) return 'before_window';
  if (interval.lower>=row.ends) return 'after_window';
  if (interval.lower<row.starts || interval.upper>=row.ends) return 'uncertain_overlap';
  return 'admitted';
}

export function requestAccess(ctx,actor,input,at) {
  const {db,auditKey,authority}=ctx;
  shape(input,['body','signature']);
  const body=shape(input.body,['exercise','service','request','proof']);
  const request=word(body.request,'request');
  const row=load(db,body.exercise);
  must(row.terminal===actor.id && row.service===word(body.service,'service'),404,'EXERCISE_UNKNOWN');
  const show=proofBody(body.proof);
  authenticate(actor.public_key,'exercise-access',input);
  const digest=commitment(input);
  const last=db.one('SELECT response FROM accesses WHERE exercise=? AND request=?',row.id,request);
  if (last) {
    const result=JSON.parse(last.response);
    must(result.digest===digest,409,'REQUEST_CONFLICT');
    const prior=db.one('SELECT envelope FROM renewal_credentials WHERE exercise=? AND request=?',
      row.id,request);
    return {...result,repeated:true,
      ...(prior?{renewalCredential:JSON.parse(prior.envelope)}:{})};
  }
  must(row.revoked_by===null && row.approved_by!==null,409,'EXERCISE_INACTIVE');
  const bound=inspectProof(ctx,actor,body.proof,at);
  must(!db.one('SELECT 1 FROM accesses WHERE proof=?',show.id),409,'PROOF_ALREADY_USED');
  const outcome=verdict(bound,row);
  const result={exercise:row.id,terminal:actor.id,service:row.service,request,digest,proof:show.id,
    interval:bound,outcome,epoch:db.epoch,observedAt:at};
  const certificate=signed(authority,'decision',{
    ...result,window:{starts:row.starts,ends:row.ends},approvedBy:row.approved_by
  });
  db.write('INSERT INTO accesses VALUES (?,?,?,?,?)',row.id,request,show.id,canonical(result),canonical(certificate));
  // Only a collection that started online with an approved offline term can
  // receive a renewal credential; ordinary time proofs keep their own lifetime.
  const renewal=issueRenewalCredential(ctx,row,result);
  log(db,auditKey,at,actor.id,'exercise.decided',row.id,{request,outcome,digest,proof:show.id});
  return {...result,repeated:false,...(renewal?{renewalCredential:renewal}:{})};
}

export function accessHistory(ctx,id,limit=50,after='') {
  load(ctx.db,id);
  numeric(limit,'limit',1,100);
  if (after!=='') word(after,'after');
  return ctx.db.rows('SELECT response FROM accesses WHERE exercise=? AND request>? ORDER BY request LIMIT ?',
    id,after,limit).map(row=>JSON.parse(row.response));
}
