import { verifyPolicy, slotHorizon } from '../policy/document.js';
import { check, fields, integer, MAX_SERIAL } from '../policy/shape.js';
import { recordChange } from './repository.js';

function revision(q, serial) {
  return q.get('SELECT * FROM revisions WHERE serial = ?', serial);
}

function stored(q, serial, station, key) {
  if (serial === null) {
    return null;
  }
  const raw = revision(q, serial);
  check(raw, 'revision_missing', 'Registered revision is missing');
  const verified = verifyPolicy(JSON.parse(raw.signed), key, station);
  check(verified.digest === raw.digest && verified.document.serial === serial,
    'revision_integrity', 'Stored policy differs from its pinned digest');
  return verified;
}

export { stored };

function slotGroups(document) {
  const groups = new Map();
  for (const record of document.records) {
    const key = record.profile + '/' + record.name;
    const group = groups.get(key);
    if (group) {
      group.push(record);
    } else {
      groups.set(key, [record]);
    }
  }
  return groups;
}

// A name uses the handoff model once any revision gives it more than one named slot.
// Single-slot names keep the original whole-directory replacement semantics.
function handoffNames(...documents) {
  const names = new Set();
  for (const document of documents) {
    if (!document) {
      continue;
    }
    for (const [key, slots] of slotGroups(document)) {
      if (slots.length > 1) {
        names.add(key);
      }
    }
  }
  return names;
}

// Published commitments cannot be rewritten by a future revision: once a slot has gone
// live, its start time and address holder are frozen, its window may only be shortened
// (an early teardown), and any continuation may not exceed the horizon already promised.
function checkHandoffContinuity(previous, candidate, now) {
  if (!previous) {
    return;
  }
  const before = slotGroups(previous.document);
  const after = slotGroups(candidate.document);
  for (const key of handoffNames(previous.document, candidate.document)) {
    const oldSlots = new Map((before.get(key) ?? []).map((slot) => [slot.slot, slot]));
    const newSlots = new Map((after.get(key) ?? []).map((slot) => [slot.slot, slot]));
    for (const [slotId, next] of newSlots) {
      const old = oldSlots.get(slotId);
      if (!old) {
        continue;
      }
      const wasLive = now >= old.startsAt;
      if (wasLive) {
        check(next.startsAt === old.startsAt, 'commitment_rewritten',
          'A live slot start time has already been promised and cannot be moved');
        check(JSON.stringify(next.addresses) === JSON.stringify(old.addresses),
          'commitment_rewritten', 'A live slot service holder has already been promised and cannot change');
        check(next.endsAt <= old.endsAt, 'commitment_rewritten',
          'A live slot window can only be shortened for an early teardown');
        if (old.holdUntil !== null) {
          // Early teardown may shorten a published continuation, but it can never
          // be pushed past the horizon already served to cached holders.
          check(next.holdUntil !== null && next.holdUntil <= old.holdUntil, 'commitment_rewritten',
            'A published continuation window cannot be extended beyond its cached horizon');
        }
        // The redeemable horizon (including a published continuation) can never be
        // pushed beyond what the previous revision already committed to holders.
        check(slotHorizon(next) <= slotHorizon(old), 'commitment_rewritten',
          'A future revision cannot extend the cache horizon already served to holders');
      }
    }
  }
}

function handoffFacts(previous, candidate, now) {
  if (!previous) {
    return { handoffNames: [], earlyTeardowns: [], handoffs: [] };
  }
  const names = [...handoffNames(previous.document, candidate.document)].sort();
  const before = slotGroups(previous.document);
  const after = slotGroups(candidate.document);
  const earlyTeardowns = [];
  for (const key of names) {
    const oldSlots = new Map((before.get(key) ?? []).map((slot) => [slot.slot, slot]));
    for (const slot of after.get(key) ?? []) {
      const old = oldSlots.get(slot.slot);
      if (old && now >= old.startsAt && slot.endsAt < old.endsAt) {
        earlyTeardowns.push({
          key, slot: slot.slot, promisedEndsAt: old.endsAt,
          revisedEndsAt: slot.endsAt, horizon: slotHorizon(slot),
        });
      }
    }
  }
  const handoffs = [];
  for (const [key, slots] of after) {
    if (!names.includes(key)) {
      continue;
    }
    const ordered = slots.slice().sort((left, right) => left.startsAt - right.startsAt);
    for (let index = 0; index + 1 < ordered.length; index += 1) {
      handoffs.push({
        key, from: ordered[index].slot, to: ordered[index + 1].slot,
        successorStartsAt: ordered[index + 1].startsAt, horizon: slotHorizon(ordered[index]),
      });
    }
  }
  return { handoffNames: names, earlyTeardowns, handoffs };
}

export function verifiedActive(q, identity, serial) {
  return stored(q, serial, identity.name, identity.key);
}

export function stage(q, identity, raw, now) {
  const verified = verifyPolicy(raw, identity.key, identity.name);
  const { serial, notAfter } = verified.document;
  return q.write(() => {
    const state = q.station();
    const prior = revision(q, serial);
    if (prior) {
      check(prior.digest === verified.digest, 'serial_conflict', 'Serial already belongs to another policy');
      return { serial, digest: prior.digest, staged: state.staged === serial, existing: true };
    }
    check(serial > state.high_water, 'serial_regression', 'Policy is below the accepted serial watermark');
    check(now >= state.last_change, 'clock_regression', 'Time precedes the last policy change');
    check(now < notAfter, 'policy_expired', 'Cannot stage an expired policy');
    q.run('INSERT INTO revisions VALUES (?, ?, ?, ?)', serial, verified.digest,
      JSON.stringify({ document: verified.document, signature: verified.signature }), now);
    q.run('UPDATE station SET staged = ?, high_water = ?, last_change = ? WHERE singleton = 1',
      serial, serial, now);
    recordChange(q, now, 'staged', serial, state.staged, { digest: verified.digest });
    return { serial, digest: verified.digest, staged: true, existing: false };
  });
}

function positive(value, place) {
  return integer(value, 1, MAX_SERIAL, place);
}

export function activate(q, identity, options, now) {
  fields(options, ['serial', 'expectedActive'], 'activation');
  const serial = positive(options.serial, 'serial');
  if (options.expectedActive !== null) {
    positive(options.expectedActive, 'expectedActive');
  }
  return q.write(() => {
    const state = q.station();
    if (state.active === serial) {
      const verified = verifiedActive(q, identity, serial);
      return { serial, digest: verified.digest, replay: true };
    }
    check(state.active === options.expectedActive, 'active_changed', 'Active policy changed');
    check(state.staged === serial, 'not_staged', 'Policy is not the current staged revision');
    check(now >= state.last_change, 'clock_regression', 'Time precedes the last policy change');
    const verified = stored(q, serial, identity.name, identity.key);
    check(verified.document.notBefore <= now && now < verified.document.notAfter,
      'activation_window', 'Policy is outside its effective window');
    const predecessor = stored(q, state.active, identity.name, identity.key);
    checkHandoffContinuity(predecessor, verified, now);
    q.run('UPDATE station SET active = ?, staged = NULL, last_change = ? WHERE singleton = 1', serial, now);
    recordChange(q, now, 'activated', serial, state.active, {
      digest: verified.digest, ...handoffFacts(predecessor, verified, now),
    });
    return { serial, digest: verified.digest, replay: false };
  });
}

export function withdraw(q, options, now) {
  fields(options, ['serial', 'reason'], 'withdrawal');
  const serial = positive(options.serial, 'serial');
  check(['operator-stop', 'event-ended', 'configuration-error'].includes(options.reason),
    'invalid_reason', 'Choose a supported withdrawal reason');
  return q.write(() => {
    const state = q.station();
    if (state.active !== serial) {
      const last = q.get(`SELECT details FROM changes WHERE serial = ? AND operation = 'withdrawn'`, serial);
      check(state.active === null && last && JSON.parse(last.details).reason === options.reason,
        'active_changed', 'Requested revision is not active');
      return { serial, replay: true };
    }
    check(now >= state.last_change, 'clock_regression', 'Time precedes the last policy change');
    q.run('UPDATE station SET active = NULL, last_change = ? WHERE singleton = 1', now);
    recordChange(q, now, 'withdrawn', serial, serial, { reason: options.reason });
    return { serial, replay: false };
  });
}

export function information(q, identity, now) {
  return q.read(() => {
    const state = q.station();
    const active = verifiedActive(q, identity, state.active);
    const waiting = stored(q, state.staged, identity.name, identity.key);
    return {
      name: identity.name,
      signer: state.signer,
      evaluatedAt: now,
      highWater: state.high_water,
      active: active && {
        serial: state.active, digest: active.digest, until: active.document.notAfter,
        status: now >= active.document.notAfter ? 'expired' : now < active.document.notBefore
          ? 'not-yet-valid' : 'current',
      },
      staged: waiting && {
        serial: waiting.document.serial, digest: waiting.digest, notBefore: waiting.document.notBefore,
        notAfter: waiting.document.notAfter, expired: now >= waiting.document.notAfter,
      },
    };
  });
}

export function expire(q, identity, serial, now) {
  return q.write(() => {
    const state = q.station();
    if (state.active !== serial || state.last_change > now) {
      return false;
    }
    const verified = verifiedActive(q, identity, serial);
    if (now < verified.document.notAfter) {
      return false;
    }
    q.run('UPDATE station SET active = NULL, last_change = ? WHERE singleton = 1', now);
    recordChange(q, now, 'expired', serial, serial, { endedAt: verified.document.notAfter });
    return true;
  });
}

export function compareRevisions(q, identity, at) {
  return q.read(() => {
    const state = q.station();
    const pair = [
      stored(q, state.active, identity.name, identity.key),
      stored(q, state.staged, identity.name, identity.key),
    ];
    check(pair[1], 'not_staged', 'No candidate is currently staged');
    return { at, before: pair[0]?.document ?? null, after: pair[1].document };
  });
}

export function describeRevision(q, identity, serial, now) {
  return q.read(() => {
    const row = q.station();
    const verified = stored(q, serial, identity.name, identity.key);
    const activities = q.all(`
      SELECT operation, at FROM changes WHERE serial = ? ORDER BY id`, serial);
    const { document } = verified;
    const lifecycle = row.active === serial ? 'active' : row.staged === serial ? 'staged' : 'historical';
    return {
      station: identity.name,
      serial,
      digest: verified.digest,
      window: { startsAt: document.notBefore, endsAt: document.notAfter },
      eligibleNow: now >= document.notBefore && now < document.notAfter && lifecycle !== 'historical',
      lifecycle,
      profiles: document.profiles.map(({ id, zones }) => ({
        id, zones,
        records: document.records.filter((entry) => entry.profile === id).length,
      })),
      activities: activities.map(({ operation, at }) => ({ operation, at })),
    };
  });
}
