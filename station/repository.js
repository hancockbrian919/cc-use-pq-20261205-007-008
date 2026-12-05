import { DatabaseSync } from 'node:sqlite';
import { check } from '../policy/shape.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS station (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  name TEXT NOT NULL,
  signer TEXT NOT NULL,
  high_water INTEGER NOT NULL DEFAULT 0,
  active INTEGER,
  staged INTEGER,
  last_change INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS revisions (
  serial INTEGER PRIMARY KEY,
  digest TEXT NOT NULL,
  signed TEXT NOT NULL,
  staged_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS changes (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  operation TEXT NOT NULL,
  serial INTEGER NOT NULL REFERENCES revisions(serial),
  prior_serial INTEGER,
  details TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS metrics (
  bucket INTEGER NOT NULL,
  profile TEXT NOT NULL,
  serial INTEGER NOT NULL,
  transport TEXT NOT NULL,
  reason TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY(bucket, profile, serial, transport, reason)
) STRICT;
`;

function transaction(db, query, work) {
  db.exec(query);
  try {
    const result = work();
    if (result && typeof result.then === 'function') {
      throw new TypeError('Station transaction must be synchronous');
    }
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch (failure) {
      throw new AggregateError([error, failure], 'Rollback failed');
    }
    throw error;
  }
}

export function openRepository(path, name, signer) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 2500;');
    const version = db.prepare('PRAGMA user_version').get().user_version;
    check(version === 0 || version === 1, 'schema_mismatch', 'Unsupported station database version');
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    transaction(db, 'BEGIN IMMEDIATE', () => {
      if (!version) {
        db.exec(SCHEMA + 'PRAGMA user_version = 1;');
      }
      db.prepare(`INSERT INTO station(singleton, name, signer) VALUES (1, ?, ?)
        ON CONFLICT(singleton) DO NOTHING`).run(name, signer);
      const row = db.prepare('SELECT name, signer FROM station').get();
      check(row.name === name && row.signer === signer, 'station_identity', 'Database belongs to a different station or signer');
    });
  } catch (error) {
    db.close();
    throw error;
  }
  const prepared = new Map();
  function statement(sql) {
    if (!prepared.has(sql)) {
      prepared.set(sql, db.prepare(sql));
    }
    return prepared.get(sql);
  }
  return {
    close: () => db.close(),
    write: (work) => transaction(db, 'BEGIN IMMEDIATE', work),
    read: (work) => transaction(db, 'BEGIN', work),
    get: (sql, ...values) => statement(sql).get(...values),
    all: (sql, ...values) => statement(sql).all(...values),
    run: (sql, ...values) => statement(sql).run(...values),
    station: () => statement('SELECT * FROM station').get(),
  };
}

export function recordChange(q, at, operation, serial, previous, details) {
  q.run('INSERT INTO changes(at, operation, serial, prior_serial, details) VALUES (?, ?, ?, ?, ?)',
    at, operation, serial, previous, JSON.stringify(details));
}

export function changePage(q, after, limit) {
  const candidates = q.all(`SELECT * FROM changes WHERE id > ? ORDER BY id LIMIT ?`,
    after, limit + 1);
  const items = candidates.slice(0, limit).map((row) => ({
    id: row.id, at: row.at, operation: row.operation,
    serial: row.serial, previousSerial: row.prior_serial, facts: JSON.parse(row.details),
  }));
  return { items, after: items.at(-1)?.id ?? after, more: candidates.length > limit };
}
