import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { ask } from '../dns/client.js';

const directory = mkdtempSync(join(tmpdir(), 'exhibit-station-'));
const signing = generateKeyPairSync('ed25519');
const publicFile = join(directory, 'policy-public.pem');
const privateFile = join(directory, 'policy-private.pem');
writeFileSync(publicFile, signing.publicKey.export({ format: 'pem', type: 'spki' }));
writeFileSync(privateFile, signing.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
const started = Date.now() - 5000;
const finish = started + 280_000;
const wideName = ['a'.repeat(60), 'b'.repeat(40), 'public', 'event', 'test'].join('.');
const place = [
  { name: 'gallery', database: join(directory, 'gallery.sqlite'), process: null },
  { name: 'library', database: join(directory, 'library.sqlite'), process: null },
];

function options(item) {
  return ['--station', item.name, '--database', item.database, '--public-key', publicFile];
}

function cli(args) {
  const result = spawnSync(process.execPath, ['ops/cli.js', ...args], { encoding: 'utf8', timeout: 5000 });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

function issue(item, serial) {
  const profile = [{ id: 'visitor', zones: ['public.event.test'] }, { id: 'staff', zones: ['staff.event.test'] }];
  const records = [
    { profile: 'visitor', name: 'schedule.public.event.test', ttl: 30, startsAt: started, endsAt: finish,
      addresses: [serial === 1 ? '192.0.2.8' : '192.0.2.18'] },
    { profile: 'staff', name: 'display.staff.event.test', ttl: 90, startsAt: started, endsAt: finish,
      addresses: ['192.0.2.40'] },
    { profile: 'visitor', name: wideName, ttl: 60, startsAt: started, endsAt: finish,
      addresses: Array.from({ length: 24 }, (_, index) => `198.51.100.${index + 1}`) },
  ];
  const path = join(directory, `${item.name}-${serial}.json`);
  const sealedPath = join(directory, `${item.name}-${serial}-signed.json`);
  writeFileSync(path, JSON.stringify({
    version: 1, station: item.name, serial, notBefore: started, notAfter: finish, profiles: profile, records,
  }));
  writeFileSync(sealedPath, JSON.stringify(cli(['sign', '--input', path, '--private-key', privateFile])));
  return sealedPath;
}

async function boot(item) {
  const child = spawn(process.execPath, ['ops/cli.js', 'serve', ...options(item),
    '--listen', 'visitor:0', '--listen', 'staff:0'], { stdio: ['ignore', 'pipe', 'inherit'] });
  item.process = child;
  const result = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Station did not start')), 4000);
    let text = '';
    child.once('error', reject);
    child.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Station exited with ${code}`));
    });
    child.stdout.on('data', (chunk) => {
      text += chunk;
      if (text.includes('\n')) {
        clearTimeout(timeout);
        try {
          resolve(JSON.parse(text.split('\n')[0]));
        } catch (error) {
          reject(error);
        }
      }
    });
  });
  item.ports = Object.fromEntries(result.endpoints.map((entry) => [entry.profile, entry.port]));
}

async function halt(item) {
  const child = item.process;
  if (child && child.exitCode === null && child.signalCode === null) {
    const done = once(child, 'exit');
    child.kill('SIGTERM');
    const [code, signal] = await done;
    assert.equal(code, 0);
    assert.equal(signal, null);
  }
  item.process = null;
}

function admin(item, command, args = []) {
  return cli([command, ...options(item), ...args]);
}

async function publicAnswer(item) {
  return ask({ port: item.ports.visitor, name: 'schedule.public.event.test' });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const SCREEN_NAME = 'mainscreen.public.event.test';
const LOBBY_NAME = 'lobby.public.event.test';

function handoffIssue(item, serial, slots, base) {
  const profile = [{ id: 'visitor', zones: ['public.event.test'] },
    { id: 'staff', zones: ['staff.event.test'] }];
  // The release stays effective across the whole exercise: it must remain activatable
  // after the earlier serial-2 policy window has elapsed, while its slots stay time-boxed.
  const notBefore = started - 5000;
  const notAfter = base + 60_000;
  const records = [
    ...slots.map((slot) => ({
      profile: 'visitor', name: SCREEN_NAME, slot: slot.slot, ttl: slot.ttl,
      startsAt: slot.startsAt, endsAt: slot.endsAt,
      ...(slot.holdUntil === undefined ? {} : { holdUntil: slot.holdUntil }),
      addresses: slot.addresses,
    })),
    { profile: 'visitor', name: LOBBY_NAME, ttl: 60, startsAt: notBefore,
      endsAt: notAfter, addresses: ['198.51.100.7'] },
  ];
  const path = join(directory, `${item.name}-handoff-${serial}.json`);
  const sealedPath = join(directory, `${item.name}-handoff-${serial}-signed.json`);
  writeFileSync(path, JSON.stringify({
    version: 1, station: item.name, serial, notBefore, notAfter, profiles: profile, records,
  }));
  writeFileSync(sealedPath, JSON.stringify(cli(['sign', '--input', path, '--private-key', privateFile])));
  return sealedPath;
}

// One release approves both the morning guide slot and the afternoon forum slot for the
// same screen name. A later release records the guide ending early while everything else
// proceeds on the original plan.
async function handoffScenario(item) {
  // Anchor the guide start slightly in the past so the first live query already hits it,
  // while every later boundary remains in the future for the real-time waits below.
  const base = Date.now() - 2000;
  const guideStart = base;
  const guidePlannedEnd = base + 14_000;
  const forumStart = base + 18_000;
  const forumEnd = base + 34_000;
  admin(item, 'stage', ['--input', handoffIssue(item, 10, [
    // The initial release already declares the bounded continuation that an orderly
    // handoff is allowed to rely on; it never exceeds the guide's own horizon.
    { slot: 'guide', ttl: 30, startsAt: guideStart, endsAt: guidePlannedEnd,
      holdUntil: forumStart, addresses: ['203.0.113.10'] },
    { slot: 'forum', ttl: 20, startsAt: forumStart, endsAt: forumEnd, addresses: ['203.0.113.20'] },
  ], base)]);
  // The library was started for the main flow; stop it before binding a fresh listener.
  await halt(item);
  admin(item, 'activate', ['--serial', '10', '--expects', '1']);
  await boot(item);

  // 1) Before handoff: the guide address is the answer and its TTL is bounded by the
  //    guide window, so a cached reply can never outlive the promised slot horizon.
  const before = await ask({ port: item.ports.visitor, name: SCREEN_NAME });
  assert.deepEqual(before.addresses, ['203.0.113.10']);
  assert.ok(before.ttl <= 18 && before.ttl >= 10, `unexpected pre-handoff ttl ${before.ttl}`);
  const unrelated = await ask({ port: item.ports.visitor, name: LOBBY_NAME });
  assert.deepEqual(unrelated.addresses, ['198.51.100.7']);

  // 2) The guide activity is withdrawn early. The revised release keeps the approved
  //    forum window and the already-published continuation horizon, shortening only the
  //    guide's own service window.
  const guideRevisedEnd = base + 10_000;
  const guideHold = forumStart;
  admin(item, 'stage', ['--input', handoffIssue(item, 11, [
    { slot: 'guide', ttl: 30, startsAt: guideStart, endsAt: guideRevisedEnd,
      holdUntil: guideHold, addresses: ['203.0.113.10'] },
    { slot: 'forum', ttl: 20, startsAt: forumStart, endsAt: forumEnd, addresses: ['203.0.113.20'] },
  ], base)]);
  admin(item, 'activate', ['--serial', '11', '--expects', '10']);
  const activation = admin(item, 'changes', ['--after', '0', '--limit', '50']);
  const handoffEvent = activation.items.find((event) =>
    event.operation === 'activated' && event.serial === 11);
  assert.equal(handoffEvent.facts.earlyTeardowns[0].promisedEndsAt, guidePlannedEnd);
  assert.equal(handoffEvent.facts.earlyTeardowns[0].revisedEndsAt, guideRevisedEnd);

  // 3) During the bounded continuation the old answer is still honoured, but marked as
  //    a hold; the TTL counts down to the exact horizon and cannot be re-issued longer.
  await sleep(guideRevisedEnd - Date.now() + 250);
  const holding = await ask({ port: item.ports.visitor, name: SCREEN_NAME });
  assert.deepEqual(holding.addresses, ['203.0.113.10']);
  assert.ok(holding.ttl >= 1 && holding.ttl <= 8, `unexpected hold ttl ${holding.ttl}`);

  // 4) At the forum start fresh requests only ever receive the new activity's address.
  await sleep(forumStart - Date.now() + 250);
  const cutover = await ask({ port: item.ports.visitor, name: SCREEN_NAME });
  assert.deepEqual(cutover.addresses, ['203.0.113.20']);
  assert.ok(cutover.ttl >= 12, `unexpected forum ttl ${cutover.ttl}`);
  const stillUnrelated = await ask({ port: item.ports.visitor, name: LOBBY_NAME });
  assert.deepEqual(stillUnrelated.addresses, ['198.51.100.7']);

  // 5) On-site explanation separates the settled facts from the newest reschedule.
  const explanation = admin(item, 'explain',
    ['--profile', 'visitor', '--name', SCREEN_NAME, '--type', '1']);
  const slotStates = Object.fromEntries(
    explanation.selection.slots.map((slot) => [slot.slot, slot.state]));
  assert.equal(slotStates.guide, 'closed');
  assert.equal(slotStates.forum, 'live');
  // The previous revision's record is the commitment actually made at release 10:
  // its own service end was the planned end, with the hold reaching the forum start.
  const priorGuide = explanation.priorCommitments.slots.find((slot) => slot.slot === 'guide');
  assert.equal(explanation.priorCommitments.serial, 10);
  assert.equal(priorGuide.endsAt, guidePlannedEnd);
  assert.equal(priorGuide.horizon, guideHold);
  assert.deepEqual(priorGuide.addresses, ['203.0.113.10']);

  // 6) Reading the historical plan still shows what was actually promised back then.
  const historical = admin(item, 'revision', ['--serial', '10']);
  assert.equal(historical.lifecycle, 'historical');
  assert.equal(historical.window.endsAt >= forumEnd, true);
  await halt(item);

  return {
    preHandoff: { addresses: before.addresses, ttl: before.ttl, horizon: guidePlannedEnd },
    earlyTeardown: {
      promisedEndsAt: guidePlannedEnd, revisedEndsAt: guideRevisedEnd, holdUntil: guideHold,
    },
    holdingReply: { addresses: holding.addresses, ttl: holding.ttl },
    cutoverReply: { addresses: cutover.addresses, ttl: cutover.ttl },
    otherNameUnaffected: stillUnrelated.addresses,
    historicalPlanRecovered: historical.serial === 10,
  };
}

try {
  for (const item of place) {
    admin(item, 'stage', ['--input', issue(item, 1)]);
    admin(item, 'activate', ['--serial', '1', '--expects', 'none']);
    await boot(item);
    assert.deepEqual((await publicAnswer(item)).addresses, ['192.0.2.8']);
  }
  const [gallery, library] = place;
  assert.equal((await ask({ port: gallery.ports.visitor, name: 'display.staff.event.test' })).rcode, 5);
  assert.deepEqual((await ask({ port: gallery.ports.staff, name: 'display.staff.event.test' })).addresses, ['192.0.2.40']);
  admin(gallery, 'stage', ['--input', issue(gallery, 2)]);
  const changes = admin(gallery, 'preview', ['--at', String(Date.now())]);
  assert.equal(changes.impact.interruptedRecords, 1);
  assert.deepEqual((await publicAnswer(gallery)).addresses, ['192.0.2.8']);
  admin(gallery, 'activate', ['--serial', '2', '--expects', '1']);
  assert.deepEqual((await publicAnswer(gallery)).addresses, ['192.0.2.18']);
  assert.deepEqual((await publicAnswer(library)).addresses, ['192.0.2.8']);
  const wide = await ask({ port: gallery.ports.visitor, name: wideName });
  assert.equal(wide.transport, 'tcp');
  assert.equal(wide.addresses.length, 24);
  await halt(gallery);
  await boot(gallery);
  assert.deepEqual((await publicAnswer(gallery)).addresses, ['192.0.2.18']);
  admin(gallery, 'withdraw', ['--serial', '2', '--reason', 'event-ended']);
  assert.equal((await publicAnswer(gallery)).rcode, 2);
  assert.deepEqual((await publicAnswer(library)).addresses, ['192.0.2.8']);
  const audit = admin(gallery, 'audit');
  assert.equal(audit.consistent, true);
  assert.equal(audit.eventCount, 5);

  // Same-zone, same-name activity-slot handoff with one synthetic early teardown.
  const handoff = await handoffScenario(library);
  const handoffAudit = admin(library, 'audit');
  assert.equal(handoffAudit.consistent, true);
  console.log(JSON.stringify({
    independentStations: place.length, venueIsolation: true, cutoverAfterRestart: true,
    withdrawnStationRcode: 2, alternateStation: '192.0.2.8', udpRetryTransport: wide.transport,
    durableChanges: audit.eventCount,
    handoff, handoffAuditConsistent: handoffAudit.consistent,
  }, null, 2));
} finally {
  await Promise.all(place.map(halt));
  rmSync(directory, { recursive: true, force: true });
}
