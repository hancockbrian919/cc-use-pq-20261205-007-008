import { inZone } from './shape.js';
import { slotHorizon, slotRedeemableAt } from './document.js';

function groupRecords(profiles, records) {
  const groups = new Map();
  for (const record of records.filter((entry) => profiles.has(entry.profile))) {
    const key = record.profile + '/' + record.name;
    const group = groups.get(key);
    if (group) {
      group.push(record);
    } else {
      groups.set(key, [record]);
    }
  }
  for (const slots of groups.values()) {
    slots.sort((left, right) => left.startsAt - right.startsAt);
  }
  return groups;
}

function scopes(document) {
  return new Map(document?.profiles.map((profile) => [profile.id, profile.zones]) ?? []);
}

function changeScope(id, prior, next) {
  if (!prior) {
    return { profile: id, change: 'added', added: next, removed: [] };
  }
  if (!next) {
    return { profile: id, change: 'removed', added: [], removed: prior };
  }
  const removed = prior.filter((old) => !next.some((zone) => inZone(old, zone)));
  const added = next.filter((zone) => !prior.some((old) => inZone(zone, old)));
  return removed.length || added.length ? { profile: id, change: 'modified', added, removed } : null;
}

function available(record, policy, at) {
  return record && at >= policy.notBefore && at < policy.notAfter && slotRedeemableAt(record, at);
}

function reachableAddresses(slots, policy, at) {
  // The newest slot that owns the name at `at` is what a fresh query receives.
  let chosen = null;
  for (const slot of slots ?? []) {
    if (available(slot, policy, at) && (!chosen || slot.startsAt >= chosen.startsAt)) {
      chosen = slot;
    }
  }
  return chosen ? chosen.addresses : [];
}

function handoffSummary(slots) {
  const handoffs = [];
  for (let index = 0; index + 1 < slots.length; index += 1) {
    const current = slots[index];
    const next = slots[index + 1];
    handoffs.push({
      from: current.slot, to: next.slot,
      successorStartsAt: next.startsAt,
      overlap: next.startsAt < current.endsAt,
      horizon: slotHorizon(current),
      heldUntil: current.holdUntil,
    });
  }
  return handoffs;
}

function changeRecord(key, before, after, active, candidate, at) {
  const oldSlots = before ?? [];
  const nextSlots = after ?? [];
  const visibleBefore = oldSlots.some((slot) => available(slot, active, at));
  const visibleAfter = nextSlots.some((slot) => available(slot, candidate, at));
  const reachable = {
    before: reachableAddresses(oldSlots, active, at),
    after: reachableAddresses(nextSlots, candidate, at),
  };
  const signature = (slots) => JSON.stringify((slots ?? []).map((slot) => [
    slot.slot, slot.addresses, slot.startsAt, slot.endsAt, slot.holdUntil,
  ]));
  const different = signature(oldSlots) !== signature(nextSlots) || visibleBefore !== visibleAfter;
  if (!different) {
    return null;
  }
  const name = (nextSlots[0] ?? oldSlots[0]).name;
  const profile = (nextSlots[0] ?? oldSlots[0]).profile;
  const multiSlot = oldSlots.length > 1 || nextSlots.length > 1;
  const beforeSet = new Set(oldSlots.flatMap((slot) => slot.addresses));
  const afterSet = new Set(nextSlots.flatMap((slot) => slot.addresses));
  return {
    name, profile,
    change: !oldSlots.length ? 'added' : !nextSlots.length ? 'removed' : 'modified',
    slots: {
      before: oldSlots.map((slot) => ({
        slot: slot.slot, startsAt: slot.startsAt, endsAt: slot.endsAt,
        horizon: slotHorizon(slot), ttl: slot.ttl, addresses: slot.addresses,
      })),
      after: nextSlots.map((slot) => ({
        slot: slot.slot, startsAt: slot.startsAt, endsAt: slot.endsAt,
        horizon: slotHorizon(slot), ttl: slot.ttl, addresses: slot.addresses,
      })),
    },
    handoffs: handoffSummary(nextSlots),
    reachable,
    ttl: { before: oldSlots.at(-1)?.ttl ?? null, after: nextSlots.at(-1)?.ttl ?? null },
    multiSlot,
    cutoverRisk: visibleBefore && (
      !visibleAfter || [...beforeSet].some((address) => !afterSet.has(address))
    ),
  };
}

export function preview({ at, before, after }) {
  const priorScope = scopes(before);
  const nextScope = scopes(after);
  const scopeChanges = [...new Set([...priorScope.keys(), ...nextScope.keys()])].sort()
    .map((id) => changeScope(id, priorScope.get(id), nextScope.get(id))).filter(Boolean);
  const prior = groupRecords(priorScope, before?.records ?? []);
  const next = groupRecords(nextScope, after.records);
  const recordChanges = [...new Set([...prior.keys(), ...next.keys()])].sort()
    .map((key) => changeRecord(key, prior.get(key), next.get(key), before, after, at)).filter(Boolean);
  const handoffPlans = recordChanges.flatMap((entry) => entry.handoffs.map((handoff) => ({
    profile: entry.profile, name: entry.name, ...handoff,
  })));
  const impact = {
    scopeChanges: scopeChanges.length,
    recordChanges: recordChanges.length,
    interruptedRecords: recordChanges.filter((record) => record.cutoverRisk).length,
    handoffs: handoffPlans.length,
  };
  return {
    at, active: before?.serial ?? null, candidate: after.serial,
    candidateReady: after.notBefore <= at && at < after.notAfter,
    impact, scopeChanges, recordChanges, handoffPlans,
  };
}
