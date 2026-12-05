import { inZone } from './shape.js';

export function loadDirectory(document) {
  const profiles = new Map();
  for (const profile of document.profiles) {
    profiles.set(profile.id, { zones: profile.zones, records: new Map() });
  }
  for (const record of document.records) {
    profiles.get(record.profile).records.set(record.name, record);
  }
  return { serial: document.serial, until: document.notAfter, profiles };
}

function reject(reason, rcode, authoritative = false) {
  return { reason, rcode, authoritative, addresses: [], ttl: 0 };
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
  const record = profile.records.get(question.name);
  if (!record || record.startsAt > now || record.endsAt <= now) {
    return reject('name-unavailable', 3, true);
  }
  if (question.type !== 1) {
    return reject('type-unavailable', 0, true);
  }
  const ttl = Math.min(record.ttl, Math.floor((record.endsAt - now) / 1000),
    Math.floor((directory.until - now) / 1000));
  return { reason: 'answer', rcode: 0, authoritative: true, addresses: [...record.addresses], ttl };
}
