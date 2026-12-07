import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fixture,keys } from './fixture.js';
import { start } from '../chronicle/main.js';
import { encodePublic,hash,keyed } from '../chronicle/crypto.js';
import { connect } from '../chronicle/transport/client.js';

// The exact schema as it existed at user_version 1, before offline renewal.
const legacySchema = `
CREATE TABLE meta(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE staff(
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('admin','operator','reviewer','auditor')),
  token TEXT UNIQUE NOT NULL,
  revoked INTEGER
) STRICT;
CREATE TABLE endpoints(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('station','terminal')),
  domain TEXT,
  public_key TEXT UNIQUE NOT NULL,
  token TEXT UNIQUE NOT NULL,
  enrolled INTEGER NOT NULL,
  disabled INTEGER,
  max_error INTEGER
) STRICT;
CREATE TABLE epochs(id INTEGER PRIMARY KEY, started_at INTEGER NOT NULL) STRICT;
CREATE TABLE rounds(
  id TEXT PRIMARY KEY,
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  created INTEGER NOT NULL, expires INTEGER NOT NULL, quorum INTEGER NOT NULL,
  max_rtt INTEGER NOT NULL, max_width INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('collecting','sealed','rejected'))
) STRICT;
CREATE TABLE challenges(
  round TEXT NOT NULL REFERENCES rounds(id),
  station TEXT NOT NULL REFERENCES endpoints(id),
  domain TEXT NOT NULL, challenge TEXT NOT NULL UNIQUE, sent INTEGER NOT NULL,
  PRIMARY KEY(round, station), UNIQUE(round,domain)
) STRICT;
CREATE TABLE readings(
  challenge TEXT PRIMARY KEY REFERENCES challenges(challenge),
  signed_body TEXT NOT NULL, signature TEXT NOT NULL, digest TEXT UNIQUE NOT NULL,
  received INTEGER NOT NULL, low INTEGER NOT NULL, high INTEGER NOT NULL
) STRICT;
CREATE TABLE estimates(
  round TEXT PRIMARY KEY REFERENCES rounds(id), envelope TEXT NOT NULL,
  digest TEXT UNIQUE NOT NULL, low INTEGER NOT NULL, high INTEGER NOT NULL,
  sealed INTEGER NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE TABLE time_proofs(
  id TEXT PRIMARY KEY, round TEXT NOT NULL REFERENCES estimates(round),
  terminal TEXT NOT NULL REFERENCES endpoints(id), nonce TEXT UNIQUE NOT NULL,
  envelope TEXT NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE TABLE exercises(
  id TEXT PRIMARY KEY, terminal TEXT NOT NULL REFERENCES endpoints(id),
  service TEXT NOT NULL, starts INTEGER NOT NULL, ends INTEGER NOT NULL,
  author TEXT NOT NULL REFERENCES staff(id), approved_by TEXT REFERENCES staff(id),
  revoked_by TEXT REFERENCES staff(id), created INTEGER NOT NULL, CHECK(ends>starts)
) STRICT;
CREATE TABLE accesses(
  exercise TEXT NOT NULL REFERENCES exercises(id), request TEXT NOT NULL,
  proof TEXT NOT NULL UNIQUE REFERENCES time_proofs(id),
  response TEXT NOT NULL, certificate TEXT NOT NULL, PRIMARY KEY(exercise,request)
) STRICT;
CREATE TABLE ledger(
  seq INTEGER PRIMARY KEY, epoch INTEGER NOT NULL REFERENCES epochs(id),
  at INTEGER NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
  data TEXT NOT NULL, previous TEXT NOT NULL, mac TEXT NOT NULL UNIQUE
) STRICT;
PRAGMA user_version=1;
`;

test('a version 1 database migrates and gains the offline renewal capability',async t=>{
  const f=await fixture(t);
  await f.stop();
  const db=new DatabaseSync(f.location);
  // Drop every object (including the v2-only tables), then recreate the
  // database exactly as a v1 store.
  for(const name of ['offline_renewals','renewal_credentials','witnesses','ledger','accesses',
    'exercises','time_proofs','estimates','readings','challenges','rounds','epochs','endpoints',
    'staff','meta']){
    db.exec('DROP TABLE IF EXISTS '+name);
  }
  db.exec(legacySchema);
  db.prepare("INSERT INTO meta VALUES ('authority',?)").run(hash(encodePublic(f.authority)));
  db.prepare("INSERT INTO meta VALUES ('audit',?)")
    .run(keyed(Buffer.from(f.auditSecret,'base64url'),'audit-key','database'));
  db.close();
  assert.equal(new DatabaseSync(f.location).prepare('PRAGMA user_version').get().user_version,1);

  const migrated=await start({
    location:f.location,authority:f.authority,auditSecret:f.auditSecret,
    admin:f.admin,clock:()=>1,wall:()=>f.base
  });
  try{
    assert.equal(new DatabaseSync(f.location).prepare('PRAGMA user_version').get().user_version,2);
    const admin=connect(migrated.url,f.admin);
    assert.deepEqual(await admin.request('/v1/witnesses'),[]);
    const witness=keys();
    await admin.request('/v1/witnesses','POST',{
      id:'meter',publicKey:encodePublic(witness),periodMs:100,maxError:10
    });
    const roster=await admin.request('/v1/witnesses');
    assert.equal(roster.length,1);
    assert.equal(roster[0].id,'meter');
    // A second restart on the migrated database stays at version 2 and opens.
    await migrated.close();
    const again=await start({
      location:f.location,authority:f.authority,auditSecret:f.auditSecret,
      admin:f.admin,clock:()=>2,wall:()=>f.base
    });
    const integrity=await connect(again.url,f.admin).request('/v1/integrity');
    assert.equal(integrity.state.renewals,0);
    await again.close();
  }finally{
    if(migrated) await migrated.close().catch(()=>{});
  }
});
