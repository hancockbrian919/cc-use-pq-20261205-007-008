const BUCKET = 60_000;
const CAP = 1024;
const RETENTION = 72 * 60 * BUCKET;

export function createMetrics(q) {
  const pending = new Map();
  return {
    record({ profile, serial, transport, reason, now }) {
      const bucket = Math.floor(now / BUCKET) * BUCKET;
      const key = JSON.stringify([bucket, profile, serial, transport, reason]);
      if (pending.size === CAP && !pending.has(key)) {
        return false;
      }
      const row = pending.get(key);
      if (row) {
        row.count++;
      } else {
        pending.set(key, { bucket, profile, serial, transport, reason, count: 1 });
      }
      return true;
    },
    flush(now) {
      if (!pending.size) {
        return;
      }
      q.write(() => {
        for (const row of pending.values()) {
          q.run(`INSERT INTO metrics VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(bucket, profile, serial, transport, reason) DO UPDATE SET count = count + excluded.count`,
          row.bucket, row.profile, row.serial, row.transport, row.reason, row.count);
        }
        q.run('DELETE FROM metrics WHERE bucket < ?', now - RETENTION);
      });
      pending.clear();
    },
  };
}

export function metricsReport(q, from, through, profile) {
  const rows = q.all(`
    SELECT bucket, profile, serial, transport, reason, count FROM metrics
    WHERE bucket >= ? AND bucket < ? AND (? IS NULL OR profile = ?)
    ORDER BY bucket, profile, serial, transport, reason`, from, through, profile, profile);
  return { from, through, profile, rows };
}
