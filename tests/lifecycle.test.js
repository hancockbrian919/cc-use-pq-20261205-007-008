import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createStation } from '../station/service.js';
import { BOARD, lab, NAME, policy, START, VISITOR } from './sample.js';

const QUERY = { name: BOARD, type: 1, klass: 1 };

test('staging is separate from cutover, buffered bytes survive restart and active CAS prevents stale operators', (t) => {
  const y = lab(t);
  const incoming = y.envelope(policy(3, { notBefore: START + 3000 }));
  const result = y.station.stage(incoming);
  assert.equal(result.existing, false);
  assert.equal(result.serial, 3);
  assert.equal(y.station.stage(incoming).existing, true);
  assert.throws(() => y.station.stage(y.envelope(policy(2))), { code: 'serial_regression' });
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').addresses[0], '192.0.2.10');
  assert.throws(() => y.station.activate({ serial: 3, expectedActive: 1 }), { code: 'activation_window' });
  y.reopen();
  assert.equal(y.station.status().staged.digest, result.digest);
  assert.equal(y.station.status().highWater, 3);
  y.time(START + 3000);
  assert.throws(() => y.station.activate({ serial: 3, expectedActive: null }), { code: 'active_changed' });
  assert.equal(y.station.activate({ serial: 3, expectedActive: 1 }).replay, false);
  assert.equal(y.station.activate({ serial: 3, expectedActive: 1 }).replay, true);
  assert.deepEqual(y.station.resolve(VISITOR, QUERY, 'udp').addresses, ['192.0.2.20']);
  assert.equal(y.station.stage(incoming).staged, false);
  assert.deepEqual(y.station.audit().issues, []);
});

test('new staged revision supersedes prior candidate without changing answers; conflicting serial is rejected', (t) => {
  const y = lab(t);
  const before = y.station.stage(y.envelope(policy(2)));
  y.station.stage(y.envelope(policy(3)));
  const conflict = policy(2);
  conflict.records[0].ttl = 3;
  assert.throws(() => y.station.stage(y.envelope(conflict)), { code: 'serial_conflict' });
  const repeated = y.station.stage(y.envelope(policy(2)));
  assert.equal(repeated.staged, false);
  assert.equal(repeated.digest, before.digest);
  assert.throws(() => y.station.activate({ serial: 2, expectedActive: 1 }), { code: 'not_staged' });
  assert.equal(y.station.status().active.serial, 1);
  assert.equal(y.station.status().staged.serial, 3);
  const history = y.station.changes(0, 2);
  assert.equal(history.more, true);
  const tail = y.station.changes(history.after, 10);
  assert.deepEqual(tail.items.map((event) => [event.operation, event.serial]), [['staged', 2], ['staged', 3]]);
  assert.equal(tail.items[1].previousSerial, 2);
});

test('withdrawal closes current DNS eligibility without reactivating a retained older revision', (t) => {
  const y = lab(t);
  y.station.stage(y.envelope(policy(2)));
  y.station.activate({ serial: 2, expectedActive: 1 });
  const first = y.station.withdraw({ serial: 2, reason: 'operator-stop' });
  assert.equal(first.replay, false);
  assert.equal(y.station.withdraw({ serial: 2, reason: 'operator-stop' }).replay, true);
  assert.throws(() => y.station.withdraw({ serial: 2, reason: 'event-ended' }), { code: 'active_changed' });
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').rcode, 2);
  y.reopen();
  assert.equal(y.station.status().active, null);
  assert.equal(y.station.status().highWater, 2);
  assert.throws(() => y.station.activate({ serial: 1, expectedActive: null }), { code: 'not_staged' });
  assert.deepEqual(y.station.audit(), { station: NAME, acceptedRevisions: 2, eventCount: 5,
    consistent: true, issues: [] });
});

test('record expiry shortens TTL and policy expiry is terminal once locally observed', (t) => {
  const y = lab(t, { started: false });
  const raw = policy(1, { notAfter: START + 3500 });
  raw.records[0].endsAt = START + 2499;
  y.station.stage(y.envelope(raw));
  y.station.activate({ serial: 1, expectedActive: null });
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').ttl, 2);
  y.time(START + 1999);
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').ttl, 0);
  y.time(START + 2499);
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').rcode, 3);
  y.time(START + 3500);
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').reason, 'policy-unavailable');
  assert.equal(y.station.status().active, null);
  assert.equal(y.station.changes(0, 10).items.at(-1).operation, 'expired');
  y.reopen();
  y.time(START + 1500);
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').reason, 'clock-regression');
  assert.throws(() => y.station.activate({ serial: 1, expectedActive: null }), { code: 'not_staged' });
  assert.deepEqual(y.station.audit().issues, []);
});

test('the station ID and signer fingerprint are frozen in the database', (t) => {
  const y = lab(t);
  assert.throws(() => createStation({ ...y.settings, name: 'east-desk' }), { code: 'station_identity' });
  assert.throws(() => createStation({ ...y.settings, key: generateKeyPairSync('ed25519').publicKey }),
    { code: 'station_identity' });
  assert.equal(y.station.status().active.serial, 1);
  assert.equal(y.station.audit().consistent, true);
});

test('audit failure prevents activation and an independent live resolver sees the subsequent committed revision', (t) => {
  const y = lab(t);
  const other = createStation(y.settings);
  t.after(() => other.close());
  y.station.stage(y.envelope(policy(2)));
  const db = new DatabaseSync(y.database);
  try {
    db.exec(`CREATE TRIGGER interrupted_activation BEFORE INSERT ON changes WHEN NEW.operation='activated'
      BEGIN SELECT RAISE(ABORT, 'cannot write audit'); END;`);
    assert.throws(() => y.station.activate({ serial: 2, expectedActive: 1 }), /cannot write audit/);
    assert.equal(other.resolve(VISITOR, QUERY, 'udp').addresses[0], '192.0.2.10');
    assert.equal(y.station.status().staged.serial, 2);
    db.exec('DROP TRIGGER interrupted_activation');
  } finally {
    db.close();
  }
  y.reopen();
  y.station.activate({ serial: 2, expectedActive: 1 });
  assert.equal(other.resolve(VISITOR, QUERY, 'udp').addresses[0], '192.0.2.20');
  const history = other.changes(0, 20).items;
  assert.deepEqual(history.map(({ operation, serial }) => [operation, serial]),
    [['staged', 1], ['activated', 1], ['staged', 2], ['activated', 2]]);
  assert.equal(other.audit().consistent, true);
});

test('integrity inspection finds a mismatched lifecycle event without changing data', (t) => {
  const y = lab(t);
  const direct = new DatabaseSync(y.database);
  try {
    direct.prepare("UPDATE changes SET details = ? WHERE operation = 'activated'")
      .run(JSON.stringify({ digest: 'c'.repeat(64) }));
    assert.equal(y.station.audit().consistent, false);
    assert.deepEqual(y.station.audit().issues, ['activate-event']);
    assert.equal(y.station.status().active.serial, 1);
    assert.equal(direct.prepare("SELECT count(*) AS n FROM changes WHERE operation='activated'").get().n, 1);
  } finally {
    direct.close();
  }
});

test('metrics persist count buckets without storing names or source addresses', (t) => {
  const y = lab(t);
  y.station.resolve(VISITOR, QUERY, 'udp');
  y.station.resolve(VISITOR, { ...QUERY, name: 'private.staff.event.test' }, 'udp');
  y.station.resolve(VISITOR, QUERY, 'tcp');
  y.station.flush();
  y.reopen();
  const row = y.station.counters(START, START + 60_000, VISITOR);
  assert.equal(row.rows.length, 3);
  assert.ok(row.rows.every((item) => item.serial === 1 && item.count === 1));
  assert.deepEqual(row.rows.map(({ transport, reason }) => [transport, reason]),
    [['tcp', 'answer'], ['udp', 'answer'], ['udp', 'out-of-zone']]);
  assert.equal(JSON.stringify(row).includes('private'), false);
  assert.equal(JSON.stringify(row).includes(BOARD), false);
});

test('operator explanation distinguishes inactive and staged policy from an actual eligible answer', (t) => {
  const y = lab(t);
  const higher = policy(4, { notBefore: START + 10_000 });
  y.station.stage(y.envelope(higher));
  const forName = { profile: VISITOR, name: BOARD, type: 1 };
  const preview = y.station.explain(forName);
  assert.equal(preview.activeSerial, 1);
  assert.equal(preview.stagedSerial, 4);
  assert.deepEqual(preview.selection.matchedZones, ['public.event.test']);
  assert.deepEqual(preview.response.addresses, ['192.0.2.10']);
  assert.equal(y.station.explain({ ...forName, name: 'panel.staff.event.test' }).reason, 'out-of-zone');
  y.station.withdraw({ serial: 1, reason: 'event-ended' });
  const stopped = y.station.explain(forName);
  assert.equal(stopped.activeSerial, null);
  assert.equal(stopped.stagedSerial, 4);
  assert.equal(stopped.response.code, 2);
  assert.equal(stopped.selection, null);
  assert.equal(y.station.counters(START, START + 60_000).rows.length, 0);
});

test('historical revision retains original policy identity and its lifecycle without being eligible', (t) => {
  const y = lab(t);
  const old = y.station.revision(1);
  assert.equal(old.lifecycle, 'active');
  y.station.stage(y.envelope(policy(2)));
  assert.equal(y.station.revision(2).lifecycle, 'staged');
  y.station.activate({ serial: 2, expectedActive: 1 });
  assert.equal(y.station.revision(2).lifecycle, 'active');
  const prior = y.station.revision(1);
  assert.equal(prior.lifecycle, 'historical');
  assert.equal(prior.eligibleNow, false);
  assert.equal(prior.digest, old.digest);
  assert.deepEqual(prior.activities, old.activities);
  assert.throws(() => y.station.revision(3), { code: 'revision_missing' });
});
