import assert from 'node:assert/strict';
import { createConnection, createServer } from 'node:net';
import { once } from 'node:events';
import test from 'node:test';
import { ask, requestTcp, requestUdp } from '../dns/client.js';
import { DnsFormat, parseQuery } from '../dns/query.js';
import { encodeQuery, encodeReply } from '../dns/reply.js';
import { summarizeReply } from '../dns/summary.js';
import { launchProfiles } from '../dns/transport.js';
import { BOARD, CHECKIN, lab, policy, STAFF, START, VISITOR } from './sample.js';

const LONG = ['a'.repeat(60), 'b'.repeat(40), 'public', 'event', 'test'].join('.');
const WIDE = Array.from({ length: 24 }, (_, index) => `198.51.100.${index + 1}`);

function payload(id = 102, name = BOARD, max = null) {
  return encodeQuery({ id, name, max });
}

function framed(data) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(data.length);
  return Buffer.concat([length, data]);
}

async function boot(t, station, profiles = [VISITOR, STAFF]) {
  const errors = [];
  const local = await launchProfiles(station, profiles.map((profile) => ({ profile, port: 0 })),
    (error) => errors.push(error));
  t.after(async () => {
    await local.close();
    assert.deepEqual(errors, []);
  });
  const ports = Object.fromEntries(local.endpoints.map(({ profile, port }) => [profile, port]));
  return { local, ports };
}

test('valid DNS and EDNS messages are normalized while retaining the original question', () => {
  const question = payload(100, 'BoArd.Public.Event.Test', 4096);
  const parsed = parseQuery(question);
  assert.equal(parsed.id, 100);
  assert.equal(parsed.name, BOARD);
  assert.equal(parsed.original, 'BoArd.Public.Event.Test');
  assert.equal(parsed.klass, 1);
  assert.equal(parsed.type, 1);
  assert.equal(parsed.edns.max, 1232);
  const rep = encodeReply(parsed, {
    authoritative: true, rcode: 0, ttl: 123, addresses: ['203.0.113.42'],
  }, 'udp');
  const reply = summarizeReply(rep, 100);
  assert.deepEqual(reply, {
    id: 100, authoritative: true, truncated: false, recursionAvailable: false,
    ttl: 123, rcode: 0, addresses: ['203.0.113.42'],
  });
  assert.equal(rep.subarray(12, 18).toString('ascii'), '\x05BoArd');
  assert.throws(() => summarizeReply(rep, 101), { code: 'bad_reply' });
  assert.throws(() => summarizeReply(Buffer.concat([rep, Buffer.of(0)]), 100), { code: 'bad_reply' });
});

test('standards-bounded defensive parsing handles malformed and unsupported structure', () => {
  const complete = payload();
  const doubled = Buffer.from(complete);
  doubled.writeUInt16BE(2, 4);
  assert.throws(() => parseQuery(doubled), DnsFormat);
  assert.throws(() => parseQuery(complete.subarray(0, -1)), DnsFormat);
  assert.throws(() => parseQuery(Buffer.concat([complete, Buffer.of(10)])), DnsFormat);
  const notStandard = Buffer.from(complete);
  notStandard.writeUInt16BE(0x0900, 2);
  assert.throws(() => parseQuery(notStandard), { rcode: 4 });
  const headerOnly = Buffer.from(complete.subarray(0, 12));
  assert.throws(() => parseQuery(headerOnly), { rcode: 1 });
  const qr = Buffer.from(complete);
  qr.writeUInt16BE(0x8100, 2);
  assert.equal(parseQuery(qr), null);
  assert.equal(parseQuery(Buffer.of(1, 2)), null);
  const edns = payload(111, BOARD, 512);
  edns[edns.length - 5] = 1;
  assert.throws(() => parseQuery(edns), DnsFormat);
  const ednsOptionsMismatch = payload(112, BOARD, 512);
  ednsOptionsMismatch.writeUInt16BE(4, ednsOptionsMismatch.length - 2);
  assert.throws(() => parseQuery(ednsOptionsMismatch), DnsFormat);
});

test('UDP endpoints isolate profiles and report refused, name not found, and type unavailable separately', async (t) => {
  const y = lab(t);
  const { local, ports } = await boot(t, y.station);
  assert.ok(local.endpoints.every(({ host, port }) => host === '127.0.0.1' && port > 0));
  const publicQuery = await ask({ port: ports.visitor, name: BOARD });
  const staffQuery = await ask({ port: ports.staff, name: BOARD });
  assert.deepEqual(publicQuery.addresses, ['192.0.2.10']);
  assert.deepEqual(staffQuery.addresses, ['192.0.2.11']);
  assert.equal(publicQuery.authoritative, true);
  assert.equal(publicQuery.recursionAvailable, false);
  assert.equal(staffQuery.transport, 'udp');

  const hidden = await ask({ port: ports.visitor, name: CHECKIN });
  assert.equal(hidden.rcode, 5);
  assert.equal(hidden.authoritative, false);
  assert.deepEqual(hidden.addresses, []);
  const available = await ask({ port: ports.staff, name: CHECKIN });
  assert.equal(available.rcode, 0);
  assert.deepEqual(available.addresses, ['192.0.2.15']);
  const unknown = await ask({ port: ports.staff, name: 'missing.staff.event.test' });
  assert.equal(unknown.rcode, 3);
  assert.equal(unknown.authoritative, true);
  const wrongFamily = await ask({ port: ports.staff, name: CHECKIN, type: 28 });
  assert.equal(wrongFamily.rcode, 0);
  assert.equal(wrongFamily.authoritative, true);
  assert.deepEqual(wrongFamily.addresses, []);
});

test('oversize RRset is truncated atomically on UDP, retried via TCP, or sent under negotiated EDNS size', async (t) => {
  const y = lab(t);
  const next = policy(2);
  next.records.push({
    name: LONG, profile: VISITOR, ttl: 25, startsAt: START, endsAt: START + 70_000, addresses: WIDE,
  });
  y.station.stage(y.envelope(next));
  y.station.activate({ serial: 2, expectedActive: 1 });
  const { ports } = await boot(t, y.station, [VISITOR]);
  const args = { name: LONG, port: ports.visitor };
  const truncated = await ask({ ...args, transport: 'udp' });
  assert.equal(truncated.truncated, true);
  assert.deepEqual(truncated.addresses, []);
  assert.equal(truncated.ttl, null);
  const complete = await ask(args);
  assert.equal(complete.transport, 'tcp');
  assert.equal(complete.retried, true);
  assert.equal(complete.truncated, false);
  assert.equal(complete.ttl, 25);
  assert.deepEqual(complete.addresses, [...WIDE].sort());
  const negotiated = await ask({ ...args, max: 1232 });
  assert.equal(negotiated.transport, 'udp');
  assert.deepEqual(negotiated.addresses, complete.addresses);
});

test('DNS TCP supports split queries and two pipelined messages on a session', async (t) => {
  const y = lab(t);
  const { ports } = await boot(t, y.station, [STAFF]);
  const socket = createConnection({ port: ports.staff, host: '127.0.0.1' });
  socket.setTimeout(1200, () => socket.destroy(new Error('test timed out')));
  try {
    await once(socket, 'connect');
    let buffered = Buffer.alloc(0);
    const answers = [];
    const done = new Promise((resolve, reject) => {
      socket.once('error', reject);
      socket.on('data', (data) => {
        buffered = Buffer.concat([buffered, data]);
        while (buffered.length >= 2 && buffered.length >= buffered.readUInt16BE(0) + 2) {
          const count = buffered.readUInt16BE(0);
          answers.push(buffered.subarray(2, 2 + count));
          buffered = buffered.subarray(2 + count);
        }
        if (answers.length === 2) {
          resolve();
        }
      });
    });
    const first = framed(payload(10, BOARD));
    socket.write(first.subarray(0, 1));
    socket.write(Buffer.concat([first.subarray(1), framed(payload(11, CHECKIN))]));
    await done;
    assert.deepEqual(summarizeReply(answers[0], 10).addresses, ['192.0.2.11']);
    assert.deepEqual(summarizeReply(answers[1], 11).addresses, ['192.0.2.15']);
    assert.equal(buffered.length, 0);
  } finally {
    socket.destroy();
  }
});

test('independent clients get bounded form errors without affecting the valid DNS listener', async (t) => {
  const y = lab(t);
  const { ports } = await boot(t, y.station, [VISITOR]);
  const packet = payload(99);
  const incomplete = packet.subarray(0, 13);
  const udp = summarizeReply(await requestUdp(ports.visitor, incomplete), 99);
  assert.equal(udp.rcode, 1);
  const tcp = summarizeReply(await requestTcp(ports.visitor, incomplete), 99);
  assert.equal(tcp.rcode, 1);
  const next = await ask({ port: ports.visitor, name: BOARD });
  assert.equal(next.rcode, 0);
  y.station.flush();
  const metrics = y.station.counters(START, START + 60_000);
  assert.equal(metrics.rows.length, 1);
  assert.equal(metrics.rows[0].count, 1);
});

test('invalid listener configuration or competing TCP bind leaves no serving profile', async (t) => {
  const y = lab(t);
  await assert.rejects(launchProfiles(y.station, [{ profile: VISITOR, port: 0 },
    { profile: VISITOR, port: 0 }]), { code: 'invalid_listeners' });
  const competitor = createServer();
  const ready = once(competitor, 'listening');
  competitor.listen(0, '127.0.0.1');
  await ready;
  const port = competitor.address().port;
  try {
    await assert.rejects(launchProfiles(y.station, [{ profile: STAFF, port: 0 },
      { profile: VISITOR, port }]), { code: 'EADDRINUSE' });
  } finally {
    await new Promise((resolve) => competitor.close(resolve));
  }
  const n = await launchProfiles(y.station, [{ profile: VISITOR, port }]);
  assert.equal((await ask({ port, name: BOARD })).rcode, 0);
  await n.close();
});
