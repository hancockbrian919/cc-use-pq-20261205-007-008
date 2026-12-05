import { hostname, id, inZone, integer, timestamp } from '../policy/shape.js';
import { decide, loadDirectory } from '../policy/lookup.js';
import { verifiedActive } from './lifecycle.js';

const responses = new Map([
  ['policy-unavailable', 'No effective policy for this query'],
  ['clock-regression', 'Station clock precedes a durable policy change'],
  ['profile-disabled', 'The active policy does not authorize this listener profile'],
  ['out-of-zone', 'Name is outside the authorized suffixes'],
  ['unsupported-class', 'The service only supports IN class'],
  ['name-unavailable', 'No live record is present in this profile'],
  ['type-unavailable', 'The name is live but this record type is not supported'],
  ['answer', 'The requested address set is eligible under the active policy'],
]);

function scope(document, profile, name, at) {
  const selected = document.profiles.find(({ id: key }) => key === profile);
  const zones = selected?.zones.filter((zone) => inZone(name, zone)) ?? [];
  const record = document.records.find((candidate) => candidate.profile === profile && candidate.name === name);
  return {
    matchedZones: zones,
    record: record ? { startsAt: record.startsAt, endsAt: record.endsAt, live: record.startsAt <= at && at < record.endsAt } : null,
  };
}

export function explain(q, identity, options, at) {
  const profile = id(options.profile, 'profile');
  const name = hostname(options.name, 'name');
  const type = integer(options.type, 1, 65535, 'type');
  timestamp(at, 'explanation time');
  return q.read(() => {
    const state = q.station();
    const active = verifiedActive(q, identity, state.active);
    const window = active && { from: active.document.notBefore, through: active.document.notAfter };
    const compiled = active && window.from <= at ? loadDirectory(active.document) : null;
    const outcome = at < state.last_change
      ? { reason: 'clock-regression', rcode: 2, addresses: [], authoritative: false, ttl: 0 }
      : decide(compiled, profile, { name, type, klass: 1 }, at);
    return {
      station: identity.name, profile, name, type, evaluatedAt: at,
      activeSerial: state.active, stagedSerial: state.staged, window,
      selection: active ? scope(active.document, profile, name, at) : null,
      reason: outcome.reason, detail: responses.get(outcome.reason),
      response: { code: outcome.rcode, addresses: outcome.addresses, ttl: outcome.ttl },
    };
  });
}
