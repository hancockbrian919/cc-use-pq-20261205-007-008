import { keyFingerprint } from '../policy/document.js';
import { decide, loadDirectory } from '../policy/lookup.js';
import { preview } from '../policy/preview.js';
import { explain } from './diagnostic.js';
import { inspectIntegrity } from './integrity.js';
import { check, id, timestamp, integer } from '../policy/shape.js';
import { activate, compareRevisions, describeRevision, expire, information, stage, verifiedActive, withdraw } from './lifecycle.js';
import { createMetrics, metricsReport } from './metrics.js';
import { changePage, openRepository } from './repository.js';

export function createStation({ database, name, key, clock = Date.now }) {
  const identity = { name: id(name, 'station'), key };
  const q = openRepository(database, identity.name, keyFingerprint(key));
  const counters = createMetrics(q);
  const now = () => timestamp(clock(), 'clock');
  let compiled;
  let cachedSerial;
  let lastReading = 0;
  try {
    const state = q.station();
    const active = verifiedActive(q, identity, state.active);
    if (active) {
      cachedSerial = state.active;
      compiled = loadDirectory(active.document);
    }
  } catch (error) {
    q.close();
    throw error;
  }

  function resolve(profile, question, transport) {
    const reading = now();
    let state = q.station();
    if (compiled && state.active === cachedSerial && reading >= compiled.until) {
      expire(q, identity, cachedSerial, reading);
      state = q.station();
    }
    const advertised = state.active;
    if (advertised !== cachedSerial) {
      const active = verifiedActive(q, identity, advertised);
      compiled = active && loadDirectory(active.document);
      cachedSerial = advertised;
      if (compiled && reading >= compiled.until) {
        if (expire(q, identity, cachedSerial, reading)) {
          cachedSerial = null;
          compiled = null;
          state = q.station();
        }
      }
    }
    let result;
    if (reading < Math.max(lastReading, state.last_change)) {
      result = { reason: 'clock-regression', rcode: 2, authoritative: false, addresses: [], ttl: 0 };
    } else {
      lastReading = reading;
      result = decide(compiled, profile, question, reading);
    }
    counters.record({ profile, serial: cachedSerial ?? 0, transport, reason: result.reason, now: reading });
    return result;
  }

  return {
    resolve,
    stage: (raw) => stage(q, identity, raw, now()),
    activate: (value) => activate(q, identity, value, now()),
    withdraw: (value) => withdraw(q, value, now()),
    preview: (at) => preview(compareRevisions(q, identity, timestamp(at, 'preview time'))),
    revision: (serial) => describeRevision(q, identity, integer(serial, 1, Number.MAX_SAFE_INTEGER, 'serial'), now()),
    explain: (options) => explain(q, identity, options, now()),
    audit: () => inspectIntegrity(q, identity),
    status: () => information(q, identity, now()),
    changes: (after, limit) => changePage(q, integer(after, 0, Number.MAX_SAFE_INTEGER, 'after'),
      integer(limit, 1, 100, 'limit')),
    counters(from, through, profile = null) {
      timestamp(from, 'from');
      timestamp(through, 'through');
      check(through > from && through - from <= 72 * 3600_000, 'invalid_window', 'Use a range of at most 72 hours');
      return metricsReport(q, from, through, profile === null ? null : id(profile, 'profile'));
    },
    flush: () => counters.flush(now()),
    close() {
      try {
        counters.flush(now());
      } finally {
        q.close();
      }
    },
  };
}
