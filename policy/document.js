import { createHash, sign, verify } from 'node:crypto';
import {
  check, fields, fixedBase64, hostname, id, integer, inZone, ipv4, items,
  MAX_SERIAL, sortedUnique, timestamp,
} from './shape.js';

const DOMAIN = 'exhibit-station.policy.v1';
const MINUTE = 60_000;
const MAX_WINDOW = 14 * 24 * 60 * MINUTE;
const PROTECTED_ZONE = 'event.test';
export const MAX_HOLD = 5 * MINUTE;
const SLOT_PATTERN = /^[a-z][a-z0-9-]{0,31}$/;
export const PRIMARY_SLOT = 'primary';

export function hash(data) {
  return createHash('sha256').update(data).digest('hex');
}

function slotId(value, place) {
  check(typeof value === 'string' && SLOT_PATTERN.test(value), 'invalid_slot',
    `${place} must be a slot identifier made of lowercase letters, digits and hyphens`);
  return value;
}

function profile(raw) {
  fields(raw, ['id', 'zones'], 'profile');
  const zones = sortedUnique(items(raw.zones, 12, 'zones').map((zone) => {
    const name = hostname(zone, 'zone');
    check(inZone(name, PROTECTED_ZONE), 'invalid_zone', 'Profiles belong to event.test');
    return name;
  }), (zone) => zone, 'zones');
  check(zones.length > 0, 'empty_zones', 'A profile needs at least one zone');
  return { id: id(raw.id, 'profile id'), zones };
}

function record(raw) {
  const keys = ['name', 'profile', 'ttl', 'addresses', 'startsAt', 'endsAt'];
  const accepted = new Set(keys);
  if (raw !== null && typeof raw === 'object' && !Array.isArray(raw)) {
    if (raw.slot !== undefined) {
      accepted.add('slot');
    }
    if (raw.holdUntil !== undefined) {
      accepted.add('holdUntil');
    }
  }
  check(raw !== null && typeof raw === 'object' && !Array.isArray(raw)
    && Object.keys(raw).length === accepted.size
    && Object.keys(raw).every((key) => accepted.has(key))
    && keys.every((key) => Object.hasOwn(raw, key)),
  'invalid_shape', `record needs fields ${keys.join(', ')}`);
  const startsAt = timestamp(raw.startsAt, 'record startsAt');
  const endsAt = timestamp(raw.endsAt, 'record endsAt');
  check(endsAt > startsAt, 'invalid_window', 'Record window must be positive');
  const slot = slotId(raw.slot ?? PRIMARY_SLOT, 'record slot');
  const holdUntil = raw.holdUntil === undefined || raw.holdUntil === null
    ? null : timestamp(raw.holdUntil, 'record holdUntil');
  if (holdUntil !== null) {
    check(holdUntil >= endsAt, 'invalid_hold', 'holdUntil must not precede the slot service window');
  }
  const addresses = sortedUnique(items(raw.addresses, 24, 'addresses').map(ipv4),
    (address) => address, 'addresses');
  check(addresses.length > 0, 'empty_addresses', 'An address record requires IPv4 addresses');
  return {
    name: hostname(raw.name, 'record name'), profile: id(raw.profile, 'record profile'),
    slot, ttl: integer(raw.ttl, 1, 300, 'record ttl'), addresses, startsAt, endsAt, holdUntil,
  };
}

// Two slots overlap in their authoritative windows when one starts before the other ends.
function windowsOverlap(left, right) {
  return left.startsAt < right.endsAt && right.startsAt < left.endsAt;
}

// A slot remains redeemable while its own window is live or during its declared continuation.
export function slotRedeemableAt(slot, at) {
  return at >= slot.startsAt && at < (slot.holdUntil ?? slot.endsAt);
}

// The exact moment an answer for this slot stops being honourable to serve or cache.
export function slotHorizon(slot) {
  return slot.holdUntil ?? slot.endsAt;
}

// Same-name slots may only coexist when every overlap is an explicitly bounded handoff.
function validateHandoffs(groups) {
  for (const slots of groups.values()) {
    const ordered = slots.slice().sort((left, right) =>
      left.startsAt - right.startsAt || left.endsAt - right.endsAt);
    for (let index = 0; index < ordered.length; index += 1) {
      const current = ordered[index];
      const next = ordered[index + 1];
      if (!next) {
        check(current.holdUntil === null, 'invalid_hold',
          'A continuation window needs a following slot to hand off to');
        continue;
      }
      check(next.startsAt >= current.startsAt, 'slot_overlap',
        'Same-name slots must be ordered in time');
      if (windowsOverlap(current, next)) {
        check(current.holdUntil !== null && current.holdUntil >= next.startsAt,
          'slot_overlap', 'Overlapping same-name slots need an explicit bounded holdUntil');
        // The extra continuation beyond the retiring slot's own window is bounded by the
        // longest cache commitment the station is allowed to have outstanding.
        check(current.holdUntil - current.endsAt <= MAX_HOLD, 'invalid_hold',
          'The simultaneous continuation window must stay within the committed cache horizon');
        check(current.holdUntil <= slotHorizon(next), 'invalid_hold',
          'The continuation window must end no later than the successor slot horizon');
        check(slotHorizon(current) <= slotHorizon(next), 'invalid_hold',
          'A retiring slot cannot outlive the slot taking over the name');
      } else if (current.holdUntil !== null) {
        check(current.holdUntil <= next.startsAt, 'invalid_hold',
          'A continuation window cannot reach past the next slot without overlapping its service');
      }
    }
  }
}

export function normalDocument(raw) {
  fields(raw, ['version', 'station', 'serial', 'notBefore', 'notAfter', 'profiles', 'records'], 'policy');
  check(raw.version === 1, 'invalid_version', 'Expected policy format 1');
  const notBefore = timestamp(raw.notBefore, 'notBefore');
  const notAfter = timestamp(raw.notAfter, 'notAfter');
  check(notAfter > notBefore && notAfter - notBefore <= MAX_WINDOW, 'invalid_window', 'Invalid policy window');
  const profiles = sortedUnique(items(raw.profiles, 32, 'profiles').map(profile), (entry) => entry.id, 'profiles');
  check(profiles.length > 0, 'empty_profiles', 'A policy needs at least one profile');
  const byId = new Map(profiles.map((entry) => [entry.id, entry]));
  const records = sortedUnique(items(raw.records, 1024, 'records').map(record),
    (entry) => entry.profile + '/' + entry.name + '/' + entry.slot, 'records');
  const handoffGroups = new Map();
  for (const entry of records) {
    const registered = byId.get(entry.profile);
    check(registered?.zones.some((zone) => inZone(entry.name, zone)), 'record_out_of_zone',
      'Record name does not belong to its profile');
    check(entry.startsAt >= notBefore && entry.endsAt <= notAfter, 'record_out_of_window',
      'Record window extends outside the policy');
    check(slotHorizon(entry) <= notAfter, 'record_out_of_window',
      'A continuation window extends outside the policy');
    const key = entry.profile + '/' + entry.name;
    const group = handoffGroups.get(key);
    if (group) {
      group.push(entry);
    } else {
      handoffGroups.set(key, [entry]);
    }
  }
  validateHandoffs(handoffGroups);
  return {
    version: 1, station: id(raw.station, 'station'), serial: integer(raw.serial, 1, MAX_SERIAL, 'serial'),
    notBefore, notAfter, profiles, records,
  };
}

function signedBytes(document) {
  return Buffer.from(JSON.stringify([DOMAIN, document]));
}

function keyType(key, type) {
  check(key?.asymmetricKeyType === 'ed25519' && key?.type === type,
    'invalid_key', `Policy key must be an Ed25519 ${type} key`);
}

export function signPolicy(raw, key) {
  keyType(key, 'private');
  const document = normalDocument(raw);
  return { document, signature: sign(null, signedBytes(document), key).toString('base64') };
}

export function verifyPolicy(raw, key, station) {
  keyType(key, 'public');
  fields(raw, ['document', 'signature'], 'signed policy');
  const document = normalDocument(raw.document);
  check(document.station === station, 'wrong_station', 'Policy belongs to another station');
  const signature = fixedBase64(raw.signature, 64, 'signature');
  const bytes = signedBytes(document);
  check(verify(null, bytes, key, signature), 'bad_signature', 'Policy signature failed verification');
  return { document, signature: raw.signature, digest: hash(bytes) };
}

export function keyFingerprint(key) {
  keyType(key, 'public');
  return hash(key.export({ format: 'der', type: 'spki' }));
}
