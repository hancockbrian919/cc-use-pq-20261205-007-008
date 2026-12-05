import { inZone } from './shape.js';
import { slotHorizon, slotRedeemableAt } from './document.js';

export function loadDirectory(document) {
  const profiles = new Map();
  for (const profile of document.profiles) {
    profiles.set(profile.id, { zones: profile.zones, records: new Map() });
  }
  for (const record of document.records) {
    const entries = profiles.get(record.profile).records;
    const slots = entries.get(record.name);
    if (slots) {
      slots.push(record);
    } else {
      entries.set(record.name, [record]);
    }
  }
  for (const slots of profiles.values()) {
    for (const group of slots.records.values()) {
      group.sort((left, right) => left.startsAt - right.startsAt);
    }
  }
  return { serial: document.serial, until: document.notAfter, profiles };
}

function reject(reason, rcode, authoritative = false) {
  return { reason, rcode, authoritative, addresses: [], ttl: 0 };
}

// Choose the slot that owns the name at `now`. A successor that has started always wins,
// so a newly served entry can never be answered with a retiring slot's address.
function selectSlot(slots, now) {
  if (!slots) {
    return null;
  }
  const live = slots.filter((slot) => slot.startsAt <= now && now < slot.endsAt);
  if (live.length) {
    return live[live.length - 1];
  }
  // No slot is in its primary service window: honour an explicitly bounded continuation
  // for operations that began before the successor's entry opened.
  const held = slots.filter((slot) => slot.holdUntil !== null && slotRedeemableAt(slot, now));
  return held[held.length - 1] ?? null;
}

export function decide(directory, profileId, question, now) {
  if (!directory || now >= directory.until) {
    return reject('policy-unavailable', 2);
  }
  const profile = directory.profiles.get(profileId);
  if (!profile) {
    return reject('profile-disabled', 5);
  }
  if (!profile.zones.some((zone) => inZone(question.name, zone))) {
    return reject('out-of-zone', 5);
  }
  if (question.klass !== 1) {
    return reject('unsupported-class', 5);
  }
  const record = selectSlot(profile.records.get(question.name), now);
  if (!record) {
    return reject('name-unavailable', 3, true);
  }
  if (question.type !== 1) {
    return reject('type-unavailable', 0, true);
  }
  const holding = now >= record.endsAt && now < slotHorizon(record);
  const ttl = Math.min(record.ttl, Math.floor((slotHorizon(record) - now) / 1000),
    Math.floor((directory.until - now) / 1000));
  return {
    reason: 'answer', rcode: 0, authoritative: true, addresses: [...record.addresses], ttl,
    slot: record.slot, holding,
    window: { startsAt: record.startsAt, endsAt: record.endsAt, horizon: slotHorizon(record) },
  };
}
