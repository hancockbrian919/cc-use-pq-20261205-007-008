import { hostname, id, inZone, integer, timestamp } from '../policy/shape.js';
import { decide, loadDirectory } from '../policy/lookup.js';
import { slotHorizon, slotRedeemableAt } from '../policy/document.js';
import { stored, verifiedActive } from './lifecycle.js';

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

function slotState(slot, at) {
  if (at < slot.startsAt) {
    return 'waiting';
  }
  if (at < slot.endsAt) {
    return 'live';
  }
  if (slot.holdUntil !== null && at < slot.holdUntil) {
    return 'holding';
  }
  return 'closed';
}

function scope(document, profile, name, at) {
  const selected = document.profiles.find(({ id: key }) => key === profile);
  const zones = selected?.zones.filter((zone) => inZone(name, zone)) ?? [];
  const slots = document.records
    .filter((candidate) => candidate.profile === profile && candidate.name === name)
    .sort((left, right) => left.startsAt - right.startsAt);
  return {
    matchedZones: zones,
    slots: slots.map((slot) => ({
      slot: slot.slot,
      startsAt: slot.startsAt,
      endsAt: slot.endsAt,
      holdUntil: slot.holdUntil,
      horizon: slotHorizon(slot),
      redeemable: slotRedeemableAt(slot, at),
      state: slotState(slot, at),
      addresses: slot.addresses,
    })),
  };
}

// What the immediately preceding revision promised for this name, so an operator can
// distinguish an actual past commitment from the newest reschedule.
function priorCommitments(q, identity, activeSerial, profile, name, at) {
  if (activeSerial === null) {
    return null;
  }
  const rows = q.all('SELECT serial FROM revisions WHERE serial < ? ORDER BY serial DESC LIMIT 1', activeSerial);
  if (!rows.length) {
    return null;
  }
  const previous = stored(q, rows[0].serial, identity.name, identity.key);
  const slots = previous.document.records
    .filter((candidate) => candidate.profile === profile && candidate.name === name)
    .sort((left, right) => left.startsAt - right.startsAt);
  if (!slots.length) {
    return null;
  }
  return {
    serial: previous.document.serial,
    slots: slots.map((slot) => ({
      slot: slot.slot, startsAt: slot.startsAt, endsAt: slot.endsAt,
      holdUntil: slot.holdUntil, horizon: slotHorizon(slot),
      committedAt: at, addresses: slot.addresses,
    })),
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
    const selection = active ? scope(active.document, profile, name, at) : null;
    return {
      station: identity.name, profile, name, type, evaluatedAt: at,
      activeSerial: state.active, stagedSerial: state.staged, window,
      selection,
      priorCommitments: active ? priorCommitments(q, identity, state.active, profile, name, at) : null,
      reason: outcome.reason, detail: responses.get(outcome.reason),
      response: {
        code: outcome.rcode, addresses: outcome.addresses, ttl: outcome.ttl,
        slot: outcome.slot ?? null,
        holding: outcome.holding ?? false,
      },
    };
  });
}
