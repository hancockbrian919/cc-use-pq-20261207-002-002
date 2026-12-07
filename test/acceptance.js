import assert from 'node:assert/strict';
import { mkdtemp,rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fixture,fails } from './fixture.js';
import { verifyArchive } from '../chronicle/authority/bundle.js';
import { forward } from '../chronicle/authority/intervals.js';
import { fileStore } from '../chronicle/edge/renewal-store.js';

let cleanup;
const f=await fixture({after(fn){cleanup=fn;}});
try{
  const first=await f.operator().open({quorum:2,windowMs:2000,maxWidth:90,maxRtt:100},['north','south']);
  assert.equal(first.errors.length,0);
  assert.equal(first.challenged.length,2);
  f.advance(4);
  await f.stationClient('north').drain();
  f.advance(4);
  await f.stationClient('south').drain();
  const {estimate}=await f.operator().seal(first.round.id);
  const now=f.base+f.tick();
  await f.propose('open',{starts:now-100,ends:now+120});
  await f.propose('border',{starts:now-120,ends:now});
  await f.approve('open');
  await f.approve('border');
  const device=f.edge();
  const p=await device.time(first.round.id,100);
  const ok=await device.use('open','log-view','entry',p.id);
  assert.equal(ok.outcome,'admitted');
  const p2=await device.time(first.round.id,100);
  assert.equal((await device.use('border','log-view','other',p2.id)).outcome,'uncertain_overlap');
  const historical=(await f.proof(first.round)).proof;
  await f.disabled('north');
  await fails(f.access(historical,'open','blocked'),410,'ESTIMATE_SOURCE_RETIRED');

  // --- Offline renewal across a power loss, witnessed by a trusted counter ---
  await f.enrollWitness('meter',{periodMs:100,maxError:10});
  const offlineRound=await f.setClock({},['south','east']);
  await f.propose('offline',{starts:f.base+f.tick()-200,ends:f.base+f.tick()+20000,offlineLimit:5000});
  await f.approve('offline');
  const onlineProof=(await f.proof(offlineRound.round)).proof;
  const startDecision=await f.access(onlineProof,'offline','collect-1');
  assert.equal(startDecision.renewalCredential.body.exercise,'offline');
  f.advance(4);
  const meter=f.witnesses.get('meter').edge;
  const before=meter.observe({terminal:'bench',exercise:'offline',request:'collect-1'});
  const start=forward(startDecision.interval,4);
  const handle={credential:startDecision.renewalCredential,before,start};
  const durable=await mkdtemp(join(tmpdir(),'chronicle-accept-'));
  const renewer=f.stationRenewer('bench','meter',fileStore(durable));
  // Station loses power; the independent counter keeps running.
  f.advanceCounter(3);
  const after=meter.observe({terminal:'bench',exercise:'offline',request:'collect-1'});
  const {attestation}=meter.attest(before,after);
  const continued=await renewer.renew(handle,{after,attestation});
  assert.equal(continued.outcome,'continued');
  // A second power loss before the operator reads it: same decision recognised.
  const rebooted=f.stationRenewer('bench','meter',fileStore(durable));
  const replayed=await rebooted.renew(handle,{after,attestation});
  assert.equal(replayed.repeated,true);
  assert.equal(replayed.record.body.id,continued.record.body.id);
  // Connectivity returns: center verifies the whole offline chain.
  const reconciled=await f.reconcile(
    rebooted.reconcileEnvelope(handle,{after,attestation},replayed.record));
  assert.equal(reconciled.outcome,'continued');
  assert.equal(reconciled.withinTerm,true);
  await rm(durable,{recursive:true,force:true});

  await f.reopen();
  await fails(f.proof(first.round),410,'ESTIMATE_EXPIRED');
  const archive=await f.req('audit','proofs/'+p.id+'/archive');
  const evidence=await f.req('audit','rounds/'+first.round.id+'/evidence');
  const checked=verifyArchive(archive,evidence,f.authorityPublic,f.roster);
  assert.equal(checked.decision.outcome,'admitted');
  const current=await f.setClock({},['south','east']);
  const next=(await f.proof(current.round)).proof;
  assert.equal((await f.access(next,'open','after-restart')).outcome,'admitted');
  const report=await f.req('audit','integrity');
  assert.equal(report.state.decisions,4);
  assert.equal(report.state.renewalCredentials,1);
  assert.equal(report.state.renewals,1);
  console.log(JSON.stringify({previousEpoch:estimate.body.epoch,currentEpoch:f.epoch(),
    original:checked.decision.outcome,boundary:'uncertain_overlap',historical:checked.status,
    offlineRenewal:{outcome:reconciled.outcome,withinTerm:reconciled.withinTerm},
    ledger:report},null,2));
}finally{
  await cleanup();
}
