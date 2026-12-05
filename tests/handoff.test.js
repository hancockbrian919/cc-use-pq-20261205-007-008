import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { normalDocument, signPolicy, verifyPolicy, MAX_HOLD } from '../policy/document.js';
import { decide, loadDirectory } from '../policy/lookup.js';
import { preview } from '../policy/preview.js';
import { lab as baseLab, NAME, START, VISITOR, STAFF } from './sample.js';

const SCREEN = 'screen.public.event.test';
const GUIDE = 'guide';
const FORUM = 'forum';
const MINUTE = 60_000;

// A two-slot handoff plan on one name inside one release.
function handoffPolicy(serial, overrides = {}) {
  const notBefore = START - 2000;
  const notAfter = START + 30 * MINUTE;
  const guideEnds = overrides.guideEnds ?? START + 10 * MINUTE;
  const guideHold = overrides.guideHold ?? null;
  const forumStarts = overrides.forumStarts ?? START + 12 * MINUTE;
  const forumEnds = overrides.forumEnds ?? START + 24 * MINUTE;
  const profiles = [{ id: VISITOR, zones: ['public.event.test'] },
    { id: STAFF, zones: ['staff.event.test', 'public.event.test'] }];
  const guide = {
    profile: VISITOR, name: SCREEN, slot: GUIDE, ttl: 120,
    startsAt: START, endsAt: guideEnds, addresses: ['192.0.2.64'],
  };
  if (guideHold !== null) {
    guide.holdUntil = guideHold;
  }
  const forum = {
    profile: VISITOR, name: SCREEN, slot: FORUM, ttl: 60,
    startsAt: forumStarts, endsAt: forumEnds, addresses: ['192.0.2.65'],
  };
  const other = {
    profile: STAFF, name: 'panel.staff.event.test', slot: 'primary', ttl: 90,
    startsAt: notBefore, endsAt: notAfter, addresses: ['192.0.2.70'],
  };
  return {
    version: 1, station: NAME, serial, notBefore, notAfter, profiles,
    records: [guide, forum, other], ...overrides.extra,
  };
}

function lab(t) {
  // Start without the sample policy pre-activated so serial 1 is the handoff release.
  return baseLab(t, { started: false });
}

test('same profile and name carries multiple ordered slots within one signed release', () => {
  const keys = generateKeyPairSync('ed25519');
  const sealed = signPolicy(handoffPolicy(1), keys.privateKey);
  const verified = verifyPolicy(sealed, keys.publicKey, NAME);
  const slots = verified.document.records.filter((record) => record.name === SCREEN);
  assert.deepEqual(slots.map((slot) => slot.slot), [FORUM, GUIDE]);
  // Normalization is order independent and the new fields are part of the signed digest.
  const shuffled = handoffPolicy(1);
  shuffled.records = [...shuffled.records].reverse();
  assert.deepEqual(signPolicy(shuffled, keys.privateKey), sealed);
  const tampered = structuredClone(sealed);
  tampered.document.records.find((record) => record.slot === GUIDE).endsAt += 1;
  assert.throws(() => verifyPolicy(tampered, keys.publicKey, NAME), { code: 'bad_signature' });
});

test('overlapping slots are rejected unless the retiring slot declares a bounded hold', () => {
  const overlap = handoffPolicy(1, {
    forumStarts: START + 8 * MINUTE, guideEnds: START + 10 * MINUTE,
  });
  assert.throws(() => normalDocument(overlap), { code: 'slot_overlap' });
  const held = handoffPolicy(1, {
    forumStarts: START + 8 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 10 * MINUTE + MAX_HOLD,
  });
  assert.doesNotThrow(() => normalDocument(held));
  const tooLong = handoffPolicy(1, {
    forumStarts: START + 8 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 10 * MINUTE + MAX_HOLD + 1,
    forumEnds: START + 28 * MINUTE,
  });
  assert.throws(() => normalDocument(tooLong), { code: 'invalid_hold' });
  // A non-overlapping continuation cannot reach past the successor's service start.
  const dangling = handoffPolicy(1, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 10 * MINUTE,
    forumEnds: START + 20 * MINUTE, guideHold: START + 13 * MINUTE,
  });
  assert.throws(() => normalDocument(dangling), { code: 'invalid_hold' });
  // A continuation that survives the successor's own horizon is not honour-able.
  const pastSuccessor = handoffPolicy(1, {
    forumStarts: START + 9 * MINUTE, guideEnds: START + 10 * MINUTE,
    forumEnds: START + 10 * MINUTE + 30_000, guideHold: START + 11 * MINUTE,
  });
  assert.throws(() => normalDocument(pastSuccessor), { code: 'invalid_hold' });
});

test('resolution hands the name over at the successor start and never serves a retired address to new entry', () => {
  const directory = loadDirectory(normalDocument(handoffPolicy(1, {
    forumStarts: START + 8 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 12 * MINUTE,
  })));
  const question = { name: SCREEN, type: 1, klass: 1 };
  const before = decide(directory, VISITOR, question, START + 2 * MINUTE);
  assert.deepEqual(before.addresses, ['192.0.2.64']);
  assert.equal(before.slot, GUIDE);
  assert.equal(before.holding, false);
  // At and after successor start, fresh queries always get the new holder.
  const cutover = decide(directory, VISITOR, question, START + 8 * MINUTE);
  assert.deepEqual(cutover.addresses, ['192.0.2.65']);
  assert.equal(cutover.slot, FORUM);
  assert.equal(cutover.holding, false);
  // TTL is clamped to the successor's own remaining window, not a long stale result.
  const nearEnd = decide(directory, VISITOR, question, START + 24 * MINUTE - 1500);
  assert.equal(nearEnd.ttl, 1);
  assert.equal(decide(directory, VISITOR, question, START + 24 * MINUTE - 400).ttl, 0);
  // Gap between slots with no live owner: NXDOMAIN, not the retired address.
  const gapped = loadDirectory(normalDocument(handoffPolicy(1)));
  const gap = decide(gapped, VISITOR, question, START + 11 * MINUTE);
  assert.equal(gap.rcode, 3);
  assert.equal(gap.authoritative, true);
  // Other names keep resolving normally.
  assert.deepEqual(decide(directory, STAFF,
    { name: 'panel.staff.event.test', type: 1, klass: 1 }, START + 2 * MINUTE).addresses,
  ['192.0.2.70']);
});

test('a declared continuation stays redeemable only for its exact bounded horizon', () => {
  const directory = loadDirectory(normalDocument(handoffPolicy(1, {
    forumStarts: START + 8 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 12 * MINUTE,
  })));
  const question = { name: SCREEN, type: 1, klass: 1 };
  // Successor already owns fresh queries; the old answer is only honoured inside its hold.
  assert.deepEqual(decide(directory, VISITOR, question, START + 9 * MINUTE).addresses,
    ['192.0.2.65']);
  // The TTL offered for the successor cannot outlive the successor window.
  const successor = decide(directory, VISITOR, question, START + 23 * MINUTE);
  assert.ok(successor.ttl <= 60);
  // After the hold horizon neither slot can resurrect the old address.
  assert.equal(decide(directory, VISITOR, question, START + 12 * MINUTE).slot, FORUM);
  assert.equal(decide(directory, VISITOR, question, START + 25 * MINUTE).rcode, 3);
});

test('an early teardown revision keeps prior cache promises and refuses to rewrite the holder', (t) => {
  const y = lab(t);
  y.station.stage(y.envelope(handoffPolicy(1, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 14 * MINUTE,
    guideHold: START + 14 * MINUTE,
  })));
  y.station.activate({ serial: 1, expectedActive: null });
  const question = { name: SCREEN, type: 1, klass: 1 };
  const initial = y.station.resolve(VISITOR, question, 'udp');
  assert.deepEqual(initial.addresses, ['192.0.2.64']);
  assert.equal(initial.window.horizon, START + 14 * MINUTE);
  // The guide activity ends early at minute 8; the bounded hold covers the forum entry
  // at minute 12 with an extra continuation of four minutes, inside the cache cap.
  const revised = handoffPolicy(2, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 8 * MINUTE,
    guideHold: START + 12 * MINUTE,
  });
  y.station.stage(y.envelope(revised));
  y.time(START + 5 * MINUTE);
  assert.doesNotThrow(() => y.station.activate({ serial: 2, expectedActive: 1 }));
  const event = y.station.changes(0, 50).items.find((item) =>
    item.operation === 'activated' && item.serial === 2);
  assert.deepEqual(event.facts.earlyTeardowns, [{
    key: `${VISITOR}/${SCREEN}`, slot: GUIDE,
    promisedEndsAt: START + 14 * MINUTE, revisedEndsAt: START + 8 * MINUTE,
    horizon: START + 12 * MINUTE,
  }]);
  // Inside the bounded continuation the retiring address stays honour-able for
  // operations already in flight; the successor is still waiting for its start.
  y.time(START + 9 * MINUTE);
  const heldAnswer = y.station.resolve(VISITOR, question, 'udp');
  assert.deepEqual(heldAnswer.addresses, ['192.0.2.64']);
  assert.equal(heldAnswer.slot, GUIDE);
  assert.equal(heldAnswer.holding, true);
  assert.ok(heldAnswer.ttl <= 180);
  // The continuation ends exactly at the forum start, so the name is only dark for
  // instants strictly inside (horizon, successor start); here they coincide at minute 12.
  y.time(START + 12 * MINUTE - 1000);
  const lastHonoured = y.station.resolve(VISITOR, question, 'udp');
  assert.deepEqual(lastHonoured.addresses, ['192.0.2.64']);
  assert.equal(lastHonoured.ttl, 1);
  assert.equal(lastHonoured.holding, true);
  // At the approved forum start the new entry takes over, never seeing the old address.
  y.time(START + 12 * MINUTE);
  const forumAnswer = y.station.resolve(VISITOR, question, 'udp');
  assert.deepEqual(forumAnswer.addresses, ['192.0.2.65']);
  assert.equal(forumAnswer.slot, FORUM);
  assert.equal(forumAnswer.holding, false);
  // Trying to move the already-promised holder or extend the live slot is rejected.
  const stolen = handoffPolicy(3, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 8 * MINUTE,
    guideHold: START + 12 * MINUTE,
  });
  stolen.records.find((record) => record.slot === GUIDE).addresses = ['192.0.2.99'];
  y.station.stage(y.envelope(stolen));
  assert.throws(() => y.station.activate({ serial: 3, expectedActive: 2 }),
    { code: 'commitment_rewritten' });
  const extended = handoffPolicy(4, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 14 * MINUTE,
    guideHold: START + 14 * MINUTE,
  });
  y.station.stage(y.envelope(extended));
  assert.throws(() => y.station.activate({ serial: 4, expectedActive: 2 }),
    { code: 'commitment_rewritten' });
});

test('not-yet-live slots may be rescheduled, and the forum takes over at its approved start', (t) => {
  const y = lab(t);
  y.station.stage(y.envelope(handoffPolicy(1, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 10 * MINUTE,
  })));
  y.station.activate({ serial: 1, expectedActive: null });
  // Forum time is moved earlier with an explicit, bounded overlap before the guide ends.
  const moved = handoffPolicy(2, {
    forumStarts: START + 9 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 10 * MINUTE,
  });
  y.station.stage(y.envelope(moved));
  y.time(START + 8 * MINUTE);
  assert.doesNotThrow(() => y.station.activate({ serial: 2, expectedActive: 1 }));
  const question = { name: SCREEN, type: 1, klass: 1 };
  y.time(START + 9 * MINUTE);
  const now = y.station.resolve(VISITOR, question, 'udp');
  assert.deepEqual(now.addresses, ['192.0.2.65']);
  assert.equal(now.slot, FORUM);
  // The signed candidate document itself retains the declared handoff plan for review.
  const forecast = preview({
    at: START + 9 * MINUTE + 1000, before: null, after: normalDocument(moved),
  });
  const plan = forecast.handoffPlans.find((entry) => entry.name === SCREEN);
  assert.equal(plan.from, GUIDE);
  assert.equal(plan.to, FORUM);
  assert.equal(plan.horizon, START + 10 * MINUTE);
});

test('explain reports waiting, live and closed slots and the previous revision commitment', (t) => {
  const y = lab(t);
  y.station.stage(y.envelope(handoffPolicy(1, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 10 * MINUTE,
  })));
  y.station.activate({ serial: 1, expectedActive: null });
  y.station.stage(y.envelope(handoffPolicy(2, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 8 * MINUTE,
    guideHold: START + 10 * MINUTE,
  })));
  y.time(START + 5 * MINUTE);
  y.station.activate({ serial: 2, expectedActive: 1 });
  // During the bounded continuation the guide slot is explicitly marked as holding.
  y.time(START + 9 * MINUTE);
  const during = y.station.explain({ profile: VISITOR, name: SCREEN, type: 1 });
  const duringStates = Object.fromEntries(during.selection.slots.map((slot) => [slot.slot, slot.state]));
  assert.equal(duringStates[GUIDE], 'holding');
  assert.equal(duringStates[FORUM], 'waiting');
  assert.equal(during.response.slot, GUIDE);
  assert.equal(during.response.holding, true);
  // After the hold horizon both sides are settled: guide closed, forum still waiting.
  y.time(START + 11 * MINUTE);
  const report = y.station.explain({ profile: VISITOR, name: SCREEN, type: 1 });
  const states = Object.fromEntries(report.selection.slots.map((slot) => [slot.slot, slot.state]));
  assert.equal(states[GUIDE], 'closed');
  assert.equal(states[FORUM], 'waiting');
  assert.equal(report.response.code, 3);
  assert.equal(report.priorCommitments.serial, 1);
  const priorGuide = report.priorCommitments.slots.find((slot) => slot.slot === GUIDE);
  assert.equal(priorGuide.horizon, START + 10 * MINUTE);
  assert.deepEqual(priorGuide.addresses, ['192.0.2.64']);
});

test('historical revisions still show what was actually promised and audit stays consistent', (t) => {
  const y = lab(t);
  y.station.stage(y.envelope(handoffPolicy(1, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 14 * MINUTE,
    guideHold: START + 14 * MINUTE,
  })));
  y.station.activate({ serial: 1, expectedActive: null });
  y.station.stage(y.envelope(handoffPolicy(2, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 8 * MINUTE,
    guideHold: START + 12 * MINUTE,
  })));
  y.time(START + 5 * MINUTE);
  y.station.activate({ serial: 2, expectedActive: 1 });
  const history = y.station.revision(1);
  const oldGuide = history.window;
  assert.equal(oldGuide.endsAt >= START + 14 * MINUTE, true);
  const audit = y.station.audit();
  assert.equal(audit.consistent, true);
  assert.deepEqual(audit.issues, []);
});

test('a published continuation cannot be extended later but may be shortened', (t) => {
  const y = lab(t);
  y.station.stage(y.envelope(handoffPolicy(1, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 12 * MINUTE,
  })));
  y.station.activate({ serial: 1, expectedActive: null });
  y.time(START + 2 * MINUTE);
  // Pushing the cached horizon past the original hold is rejected.
  const extended = handoffPolicy(2, {
    forumStarts: START + 13 * MINUTE, guideEnds: START + 10 * MINUTE,
    forumEnds: START + 26 * MINUTE, guideHold: START + 13 * MINUTE,
  });
  y.station.stage(y.envelope(extended));
  assert.throws(() => y.station.activate({ serial: 2, expectedActive: 1 }),
    { code: 'commitment_rewritten' });
  // Keeping the same horizon while ending the service window earlier is the allowed path.
  const shortened = handoffPolicy(3, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 8 * MINUTE,
    guideHold: START + 12 * MINUTE,
  });
  y.station.stage(y.envelope(shortened));
  assert.doesNotThrow(() => y.station.activate({ serial: 3, expectedActive: 1 }));
  const facts = y.station.changes(0, 50).items
    .find((event) => event.operation === 'activated' && event.serial === 3).facts;
  assert.equal(facts.earlyTeardowns[0].revisedEndsAt, START + 8 * MINUTE);
  assert.equal(facts.earlyTeardowns[0].horizon, START + 12 * MINUTE);
});

test('TTL never lets a slot answer be cached past its redeemable horizon', () => {
  const directory = loadDirectory(normalDocument(handoffPolicy(1, {
    forumStarts: START + 8 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 12 * MINUTE,
  })));
  const question = { name: SCREEN, type: 1, klass: 1 };
  // The forum is already the live owner near handoff; its own remaining window, not a
  // stale long TTL, bounds the answer.
  const late = decide(directory, VISITOR, question, START + 11 * MINUTE);
  assert.equal(late.slot, FORUM);
  assert.equal(late.holding, false);
  assert.ok(late.ttl <= 60 && late.ttl > 0);
  // The forum answer is clamped to its own remaining window rather than the old horizon.
  const forum = decide(directory, VISITOR, question, START + 8 * MINUTE);
  assert.equal(forum.slot, FORUM);
  assert.ok(forum.ttl <= Math.floor((forum.window.horizon - (START + 8 * MINUTE)) / 1000));
});

test('a successor slot can be introduced in a later release while ordinary names stay unchanged', (t) => {
  const y = lab(t);
  const onlyGuide = handoffPolicy(1, {
    forumStarts: START + 12 * MINUTE, guideEnds: START + 10 * MINUTE,
  });
  // Drop the forum slot for the first release.
  onlyGuide.records = onlyGuide.records.filter((record) => record.slot !== FORUM);
  y.station.stage(y.envelope(onlyGuide));
  y.station.activate({ serial: 1, expectedActive: null });
  const question = { name: SCREEN, type: 1, klass: 1 };
  assert.equal(y.station.resolve(VISITOR, question, 'udp').slot, GUIDE);
  // The approved forum is added in the next release without touching the guide holder
  // or extending its promised horizon (the hold ends at the original guide end).
  const withForum = handoffPolicy(2, {
    forumStarts: START + 10 * MINUTE, guideEnds: START + 10 * MINUTE,
    guideHold: START + 10 * MINUTE,
  });
  y.station.stage(y.envelope(withForum));
  y.time(START + 2 * MINUTE);
  assert.doesNotThrow(() => y.station.activate({ serial: 2, expectedActive: 1 }));
  y.time(START + 10 * MINUTE);
  assert.equal(y.station.resolve(VISITOR, question, 'udp').slot, FORUM);
  // An unrelated name keeps serving through both revisions.
  assert.deepEqual(
    y.station.resolve(STAFF, { name: 'panel.staff.event.test', type: 1, klass: 1 }, 'udp').addresses,
    ['192.0.2.70']);
});
