import { inZone } from './shape.js';

function mapRecords(profiles, records) {
  return new Map(records.filter((record) => profiles.has(record.profile))
    .map((record) => [record.profile + '/' + record.name, record]));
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
  return record && at >= policy.notBefore && at < policy.notAfter &&
    at >= record.startsAt && at < record.endsAt;
}

function changeRecord(key, before, after, active, candidate, at) {
  const old = before.get(key);
  const next = after.get(key);
  const visibleBefore = Boolean(available(old, active, at));
  const visibleAfter = Boolean(available(next, candidate, at));
  const reachable = {
    before: visibleBefore ? old.addresses : [],
    after: visibleAfter ? next.addresses : [],
  };
  const different = JSON.stringify(old) !== JSON.stringify(next) || visibleBefore !== visibleAfter;
  if (!different) {
    return null;
  }
  return {
    name: (next ?? old).name, profile: (next ?? old).profile,
    change: !old ? 'added' : !next ? 'removed' : 'modified',
    reachable, ttl: { before: old?.ttl ?? null, after: next?.ttl ?? null },
    cutoverRisk: visibleBefore && (
      !visibleAfter || old.addresses.some((address) => !next.addresses.includes(address))
    ),
  };
}

export function preview({ at, before, after }) {
  const priorScope = scopes(before);
  const nextScope = scopes(after);
  const scopeChanges = [...new Set([...priorScope.keys(), ...nextScope.keys()])].sort()
    .map((id) => changeScope(id, priorScope.get(id), nextScope.get(id))).filter(Boolean);
  const prior = mapRecords(priorScope, before?.records ?? []);
  const next = mapRecords(nextScope, after.records);
  const recordChanges = [...new Set([...prior.keys(), ...next.keys()])].sort()
    .map((key) => changeRecord(key, prior, next, before, after, at)).filter(Boolean);
  const impact = {
    scopeChanges: scopeChanges.length,
    recordChanges: recordChanges.length,
    interruptedRecords: recordChanges.filter((record) => record.cutoverRisk).length,
  };
  return {
    at, active: before?.serial ?? null, candidate: after.serial,
    candidateReady: after.notBefore <= at && at < after.notAfter,
    impact, scopeChanges, recordChanges,
  };
}
