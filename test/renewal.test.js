import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp,rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fixture,fails } from './fixture.js';
import { authenticate,encodePublic,signed } from '../chronicle/crypto.js';
import { fileStore,memoryStore } from '../chronicle/edge/renewal-store.js';
import { renewer as makeRenewer } from '../chronicle/edge/renewer.js';
import { forward } from '../chronicle/authority/intervals.js';

async function prepare(f,{offlineLimit=5000,request='collect-a',exercise='reading',advanceBefore=4}={}){
  const {round}=await f.setClock();
  await f.enrollWitness('meter');
  await f.propose(exercise,{ends:f.base+f.tick()+20000,offlineLimit});
  await f.approve(exercise);
  const proof=(await f.proof(round)).proof;
  const decision=await f.access(proof,exercise,request);
  assert.equal(decision.outcome,'admitted');
  assert.ok(decision.renewalCredential,'a renewal credential is granted online');
  f.advance(advanceBefore);
  const meter=f.witnesses.get('meter').edge;
  const before=meter.observe({terminal:'bench',exercise,request});
  const start=forward(decision.interval,advanceBefore);
  const handle={credential:decision.renewalCredential,before,start};
  return {round,decision,meter,handle,request,exercise};
}

function postRestart(f,meter,handle,counterSteps){
  f.advanceCounter(counterSteps);
  const subject={terminal:'bench',exercise:handle.before.body.exercise,request:handle.before.body.request};
  const after=meter.observe(subject);
  const {attestation}=meter.attest(handle.before,after);
  return {after,attestation};
}

test('only exercises approved with an offline term receive a renewal credential',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.enrollWitness('meter');
  await f.propose('plain');
  await f.approve('plain');
  const plain=await f.access((await f.proof(round)).proof,'plain');
  assert.equal(plain.renewalCredential,undefined);
  const declared=await f.req('watch','exercises/plain');
  assert.equal(declared.offlineLimit,null);
  await f.propose('offline',{},'bench');
  await fails(f.req('audit','exercises/missing/approve','POST'),403,'ROLE_DENIED');
});

test('only a clearly admitted online start mints a renewal credential',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.enrollWitness('meter');
  const center=f.base+f.tick();
  // Window starts exactly at the interval edge so the verdict is uncertain.
  await f.propose('borderline',{starts:center,ends:center+200,offlineLimit:5000});
  await f.approve('borderline');
  const decision=await f.access((await f.proof(round)).proof,'borderline');
  assert.equal(decision.outcome,'uncertain_overlap');
  assert.equal(decision.renewalCredential,undefined);
  const integrity=await f.req('audit','integrity');
  assert.equal(integrity.state.renewalCredentials,0);
});

test('offline proposal rejects an out of range term',async t=>{
  const f=await fixture(t);
  await fails(f.req('watch','exercises','POST',{
    id:'bad',terminal:'bench',service:'log-view',
    starts:f.base+f.tick(),ends:f.base+f.tick()+100,offlineLimit:0
  }),422,'INVALID_INTEGER');
});

test('station continues the same operation offline after a restart within the fixed deadline',async t=>{
  const f=await fixture(t);
  const {handle,meter,decision}=await prepare(f);
  const renewer=f.stationRenewer('bench','meter');
  const chain=postRestart(f,meter,handle,5);
  const result=await renewer.renew(handle,chain);
  assert.equal(result.repeated,false);
  assert.equal(result.outcome,'continued');
  assert.ok(result.interval.upper<result.deadline);
  // The decision is signed by the station and bound to the original operation.
  authenticate(encodePublic(f.endpoints.bench.key),'renewal-decision',result.record);
  const body=result.record.body;
  assert.equal(body.exercise,'reading');
  assert.equal(body.request,'collect-a');
  assert.equal(body.credential,handle.credential.body.id);
  assert.equal(body.claim,body.id);
  assert.ok(body.interval.upper>decision.interval.upper);
});

test('a chain bound to another device or operation cannot drive the renewal',async t=>{
  const f=await fixture(t);
  const {handle,meter}=await prepare(f);
  const renewer=f.stationRenewer('bench','meter');
  // The witness signs a chain for a different terminal; the station-side
  // verifier rejects it because the subject does not match the credential.
  const foreignBefore=meter.observe({terminal:'spare',exercise:'reading',request:'collect-a'});
  const foreignAfter=meter.observe({terminal:'spare',exercise:'reading',request:'collect-a'});
  const foreignAttestation=meter.attest(foreignBefore,foreignAfter).attestation;
  await fails(renewer.renew(handle,{
    after:foreignAfter,attestation:foreignAttestation
  }),403,'WITNESS_SUBJECT_MISMATCH');
});

test('an unpinned or tampered witness signature is rejected offline',async t=>{
  const f=await fixture(t);
  const {handle,meter}=await prepare(f);
  const pins=new Map(f.witnessPins('meter'));
  const tampered=makeRenewer({
    key:f.endpoints.bench.key,id:'bench',authority:f.authorityPublic,witnessPins:new Map([
      ['meter',{...pins.get('meter'),maxError:pins.get('meter').maxError+1}]
    ])
  });
  const chain=postRestart(f,meter,handle,3);
  await fails(tampered.renew(handle,chain),403,'WITNESS_PARAMETER_MISMATCH');
});

test('deadline reached stays pending or ended rather than admitting continuation',async t=>{
  const f=await fixture(t);
  // Small term: credential deadline = start upper + term.
  const {handle,meter}=await prepare(f,{offlineLimit:200});
  const renewer=f.stationRenewer('bench','meter');
  // 5 counter ticks * 100ms period = 500ms nominal, well past the 200ms term.
  let chain=postRestart(f,meter,handle,5);
  let result=await renewer.renew(handle,chain);
  assert.ok(['pending_confirmation','ended'].includes(result.outcome));
  assert.notEqual(result.outcome,'continued');
  // Even further: the whole interval is past the deadline, so it has ended.
  const handle2={...handle};
  chain=postRestart(f,meter,handle2,1000);
  result=await renewer.renew(handle2,chain);
  assert.equal(result.outcome,'ended');
  assert.ok(result.interval.lower>=result.deadline);
});

test('repeating the same renewal recognises the original decision',async t=>{
  const f=await fixture(t);
  const dir=await mkdtemp(join(tmpdir(),'chronicle-renewal-'));
  t.after(async()=>rm(dir,{recursive:true,force:true}));
  const {handle,meter}=await prepare(f);
  const first=f.stationRenewer('bench','meter',fileStore(dir));
  const chain=postRestart(f,meter,handle,4);
  const one=await first.renew(handle,chain);
  assert.equal(one.repeated,false);
  // A brand new process after another power loss, same durable store.
  const rebooted=f.stationRenewer('bench','meter',fileStore(dir));
  const again=await rebooted.renew(handle,chain);
  assert.equal(again.repeated,true);
  assert.equal(again.record.body.id,one.record.body.id);
});

test('recorded decision and current usability are expressed separately',async t=>{
  const f=await fixture(t);
  const {handle,meter}=await prepare(f,{offlineLimit:1000});
  const store=memoryStore();
  const renewer=f.stationRenewer('bench','meter',store);
  // First renewal, safely within the term, is persisted as the decision.
  const first=await renewer.renew(handle,postRestart(f,meter,handle,1));
  assert.equal(first.outcome,'continued');
  const storedId=first.record.body.id;
  // A later observation crosses the deadline. checkNow keeps returning the
  // immutable recorded decision while separately reporting that the operation
  // can no longer continue right now.
  const later=await renewer.checkNow(first.record,handle,postRestart(f,meter,handle,1000));
  assert.equal(later.decision.body.id,storedId);
  assert.equal(later.recordedOutcome,'continued');
  assert.equal(later.current.canContinue,false);
  assert.notEqual(later.current.outcome,'continued');
});

test('center reconciles the offline chain and distinguishes a new collection attempt',async t=>{
  const f=await fixture(t);
  const {handle,meter,exercise,request}=await prepare(f);
  const renewer=f.stationRenewer('bench','meter');
  const chain=postRestart(f,meter,handle,4);
  const result=await renewer.renew(handle,chain);
  assert.equal(result.outcome,'continued');
  const envelope=renewer.reconcileEnvelope(handle,chain,result.record);
  const reconciled=await f.reconcile(envelope);
  assert.equal(reconciled.repeated,false);
  assert.equal(reconciled.outcome,'continued');
  assert.equal(reconciled.withinTerm,true);
  assert.equal(reconciled.newCollectionRejected,false);
  assert.equal(reconciled.exercise,exercise);
  assert.equal(reconciled.request,request);
  // Exact retransmission is idempotent.
  const again=await f.reconcile(envelope);
  assert.equal(again.repeated,true);
  assert.equal(again.id,reconciled.id);
  // Reusing the credential for a different request is a scope violation. The
  // envelope stays correctly signed; only the request binding is changed, so
  // this represents presenting the original credential to start a new
  // collection rather than continuing the old one.
  const reuse=signed(f.endpoints.bench.key,'renewal-reconcile',{
    ...envelope.body,request:'collect-b'
  });
  await fails(f.reconcile(reuse),409,'RENEWAL_SCOPE_MISMATCH');
  const history=await f.req('watch','exercises/'+exercise+'/renewals');
  assert.equal(history.length,1);
  assert.equal(history[0].outcome,'continued');
});

test('a reconciled ended operation is reported outside its term',async t=>{
  const f=await fixture(t);
  const {handle,meter}=await prepare(f,{offlineLimit:150});
  const renewer=f.stationRenewer('bench','meter');
  const chain=postRestart(f,meter,handle,1000);
  const result=await renewer.renew(handle,chain);
  assert.equal(result.outcome,'ended');
  const envelope=renewer.reconcileEnvelope(handle,chain,result.record);
  const reconciled=await f.reconcile(envelope);
  assert.equal(reconciled.outcome,'ended');
  assert.equal(reconciled.withinTerm,false);
});

test('integrity covers renewal credentials and offline renewal chains',async t=>{
  const f=await fixture(t);
  const {handle,meter}=await prepare(f);
  const renewer=f.stationRenewer('bench','meter');
  const chain=postRestart(f,meter,handle,4);
  const result=await renewer.renew(handle,chain);
  await f.reconcile(renewer.reconcileEnvelope(handle,chain,result.record));
  const report=await f.req('audit','integrity');
  assert.equal(report.state.renewalCredentials,1);
  assert.equal(report.state.renewals,1);
});

test('disabling a witness fences new use but leaves the reconciled chain verifiable',async t=>{
  const f=await fixture(t);
  const {handle,meter,exercise}=await prepare(f);
  const renewer=f.stationRenewer('bench','meter');
  const chain=postRestart(f,meter,handle,4);
  const result=await renewer.renew(handle,chain);
  const envelope=renewer.reconcileEnvelope(handle,chain,result.record);
  await f.reconcile(envelope);
  const disable=await f.disableWitness('meter');
  assert.equal(disable.repeated,false);
  const roster=await f.req('audit','witnesses');
  assert.equal(roster[0].disabledAt!==null,true);
  // The historical chain still reconciles (idempotent) and integrity holds.
  const again=await f.reconcile(envelope);
  assert.equal(again.repeated,true);
  assert.equal(again.witnessDisabled,true);
  const history=await f.req('watch','exercises/'+exercise+'/renewals');
  assert.equal(history[0].outcome,'continued');
  const report=await f.req('audit','integrity');
  assert.equal(report.state.renewals,1);
});
