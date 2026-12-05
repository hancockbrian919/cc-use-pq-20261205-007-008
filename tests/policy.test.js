import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { normalDocument, signPolicy, verifyPolicy } from '../policy/document.js';
import { decide, loadDirectory } from '../policy/lookup.js';
import { preview } from '../policy/preview.js';
import { BOARD, CHECKIN, lab, NAME, policy, STAFF, START, VISITOR } from './sample.js';

test('policy envelope has stable normalized order and applies to exactly one station', () => {
  const keys = generateKeyPairSync('ed25519');
  const base = policy();
  const reversed = { ...base,
    profiles: [...base.profiles].reverse().map((row) => ({ ...row, zones: [...row.zones].reverse() })),
    records: [...base.records].reverse(),
  };
  const a = signPolicy(base, keys.privateKey);
  const b = signPolicy(reversed, keys.privateKey);
  assert.deepEqual(a, b);
  const verified = verifyPolicy(a, keys.publicKey, NAME);
  assert.equal(verified.document.serial, 1);
  assert.equal(verified.digest.length, 64);
  assert.throws(() => verifyPolicy(a, keys.publicKey, 'south-desk'), { code: 'wrong_station' });
  assert.throws(() => verifyPolicy(a, generateKeyPairSync('ed25519').publicKey, NAME), {
    code: 'bad_signature',
  });
  assert.throws(() => signPolicy(base, keys.publicKey), { code: 'invalid_key' });
  assert.throws(() => verifyPolicy({ ...a, signature: a.signature.replace(/==$/, '=_') },
    keys.publicKey, NAME), { code: 'invalid_encoding' });
});

test('policy mutation is detected and extra control fields are not signed away', () => {
  const keys = generateKeyPairSync('ed25519');
  const value = signPolicy(policy(), keys.privateKey);
  const changed = structuredClone(value);
  changed.document.records[0].addresses = ['198.51.100.52'];
  assert.throws(() => verifyPolicy(changed, keys.publicKey, NAME), { code: 'bad_signature' });
  const extended = { ...value, unchecked: 'new behavior' };
  assert.throws(() => verifyPolicy(extended, keys.publicKey, NAME), { code: 'invalid_shape' });
  const changedEnvelope = { ...value, document: { ...value.document, unchecked: 'new behavior' } };
  assert.throws(() => verifyPolicy(changedEnvelope, keys.publicKey, NAME), { code: 'invalid_shape' });
});

test('record names, profile scoping and activity windows are validated before storage', () => {
  const raw = policy();
  const [first] = raw.records;
  const variants = [
    [{ name: 'board.notpublic.event.test' }, 'record_out_of_zone'],
    [{ name: 'board.public.event.test.bad.test' }, 'record_out_of_zone'],
    [{ name: 'Board.public.event.test' }, 'invalid_name'],
    [{ name: 'bad_.public.event.test' }, 'invalid_name'],
    [{ profile: 'offline' }, 'record_out_of_zone'],
    [{ ttl: 0 }, 'invalid_number'],
    [{ addresses: ['192.000.2.11'] }, 'invalid_address'],
    [{ addresses: ['192.0.2.11', '192.0.2.11'] }, 'duplicate_identity'],
    [{ addresses: [] }, 'empty_addresses'],
    [{ startsAt: raw.notBefore - 1 }, 'record_out_of_window'],
    [{ endsAt: first.startsAt }, 'invalid_window'],
  ];
  for (const [changes, code] of variants) {
    assert.throws(() => normalDocument({ ...raw, records: [{ ...first, ...changes }] }), { code });
  }
  assert.throws(() => normalDocument({ ...raw, profiles: [...raw.profiles, raw.profiles[0]] }),
    { code: 'duplicate_identity' });
  assert.throws(() => normalDocument({ ...raw, records: [...raw.records, first] }),
    { code: 'duplicate_identity' });
  assert.throws(() => normalDocument({ ...raw, profiles: [{ id: STAFF, zones: ['english.test'] }] }),
    { code: 'invalid_zone' });
});

test('same hostname can respond differently by profile; errors distinguish lack of zone and missing record', () => {
  const directory = loadDirectory(normalDocument(policy()));
  function lookup(profile, name, type = 1, klass = 1, at = START) {
    return decide(directory, profile, { name, type, klass }, at);
  }
  assert.deepEqual(lookup(VISITOR, BOARD).addresses, ['192.0.2.10']);
  assert.deepEqual(lookup(STAFF, BOARD).addresses, ['192.0.2.11']);
  assert.equal(lookup(VISITOR, CHECKIN).rcode, 5);
  assert.equal(lookup('student-missing', BOARD).reason, 'profile-disabled');
  const nonexistent = lookup(VISITOR, 'missing.public.event.test');
  assert.equal(nonexistent.authoritative, true);
  assert.equal(nonexistent.rcode, 3);
  const nodata = lookup(VISITOR, BOARD, 28);
  assert.equal(nodata.rcode, 0);
  assert.equal(nodata.reason, 'type-unavailable');
  assert.deepEqual(nodata.addresses, []);
  assert.equal(lookup(VISITOR, BOARD, 1, 3).reason, 'unsupported-class');
  assert.equal(lookup(VISITOR, 'notpublic.event.test').reason, 'out-of-zone');
});

test('preview compares time, scope and address effects without changing the running policy', (t) => {
  const y = lab(t);
  const changed = policy(2, { notBefore: START + 2000 });
  changed.records = changed.records.filter((row) => row.name !== CHECKIN);
  changed.profiles.find((row) => row.id === STAFF).zones = ['public.event.test'];
  y.station.stage(y.envelope(changed));
  const early = y.station.preview(START);
  assert.equal(early.candidateReady, false);
  assert.equal(early.impact.interruptedRecords, 3);
  const at = y.station.preview(START + 2000);
  assert.equal(at.candidateReady, true);
  assert.deepEqual(at.scopeChanges, [{ profile: STAFF, change: 'modified',
    added: [], removed: ['staff.event.test'] }]);
  const record = at.recordChanges.find((item) => item.profile === VISITOR);
  assert.equal(record.cutoverRisk, true);
  assert.deepEqual(record.reachable, { before: ['192.0.2.10'], after: ['192.0.2.20'] });
  assert.equal(y.station.status().active.serial, 1);
  assert.equal(y.station.status().staged.serial, 2);
  assert.equal(y.station.changes(0, 10).items.length, 3);
  const fromNothing = preview({ at: START, before: null, after: policy() });
  assert.equal(fromNothing.impact.recordChanges, 3);
  assert.equal(fromNothing.impact.interruptedRecords, 0);
});
