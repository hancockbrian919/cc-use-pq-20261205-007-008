import { verifyPolicy } from '../policy/document.js';

function stateIssues(projected, row, issues) {
  if (row.high_water !== projected.highWater) {
    issues.add('watermark-differs');
  }
  if (row.active !== projected.active || row.staged !== projected.staged) {
    issues.add('pointers-differ');
  }
  if (row.last_change !== projected.lastChange) {
    issues.add('last-change-differs');
  }
}

function verifiedRows(q, identity, issues) {
  const results = new Map();
  for (const row of q.all('SELECT * FROM revisions ORDER BY serial')) {
    try {
      const policy = verifyPolicy(JSON.parse(row.signed), identity.key, identity.name);
      if (policy.document.serial !== row.serial || policy.digest !== row.digest) {
        issues.add('revision-digest');
      }
      results.set(row.serial, { ...policy, stagedAt: row.staged_at });
    } catch {
      issues.add('revision-signature');
    }
  }
  return results;
}

function applyEvent(event, found, projected, issues) {
  if (!found) {
    issues.add('orphan-event');
    return;
  }
  if (event.at < projected.lastChange) {
    issues.add('event-order');
  }
  try {
    const details = JSON.parse(event.details);
    if (event.operation === 'staged') {
      if (event.serial <= projected.highWater || event.prior_serial !== projected.staged ||
          details.digest !== found.digest || event.at !== found.stagedAt ||
          event.at >= found.document.notAfter) {
        issues.add('stage-event');
      }
      projected.highWater = event.serial;
      projected.staged = event.serial;
      projected.seen.add(event.serial);
    } else if (event.operation === 'activated') {
      if (projected.staged !== event.serial || event.prior_serial !== projected.active ||
          details.digest !== found.digest ||
          event.at < found.document.notBefore || event.at >= found.document.notAfter) {
        issues.add('activate-event');
      }
      projected.active = event.serial;
      projected.staged = null;
    } else if (event.operation === 'withdrawn' || event.operation === 'expired') {
      if (projected.active !== event.serial || event.prior_serial !== event.serial) {
        issues.add('close-event');
      }
      if (event.operation === 'expired' &&
        (event.at < found.document.notAfter || details.endedAt !== found.document.notAfter)) {
        issues.add('expiry-event');
      }
      projected.active = null;
    } else {
      issues.add('unknown-event');
    }
  } catch {
    issues.add('invalid-event');
  }
  projected.lastChange = event.at;
}

export function inspectIntegrity(q, identity) {
  return q.read(() => {
    const issues = new Set();
    const revisions = verifiedRows(q, identity, issues);
    const events = q.all('SELECT * FROM changes ORDER BY id');
    const projected = { highWater: 0, active: null, staged: null, lastChange: 0, seen: new Set() };
    for (const event of events) {
      applyEvent(event, revisions.get(event.serial), projected, issues);
    }
    if (revisions.size !== projected.seen.size) {
      issues.add('missing-stage-event');
    }
    stateIssues(projected, q.station(), issues);
    return {
      station: identity.name, acceptedRevisions: revisions.size, eventCount: events.length,
      consistent: issues.size === 0, issues: [...issues],
    };
  });
}
