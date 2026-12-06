import { DatabaseSync } from 'node:sqlite';
import { ensure } from '../config/values.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS installation (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  network TEXT NOT NULL,
  network_digest TEXT NOT NULL,
  active TEXT NOT NULL,
  candidate TEXT,
  changed_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  digest TEXT NOT NULL,
  document TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS observations (
  collector TEXT NOT NULL,
  slot INTEGER NOT NULL,
  number INTEGER NOT NULL,
  digest TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('partial', 'complete')),
  envelope TEXT NOT NULL,
  recorded INTEGER NOT NULL,
  PRIMARY KEY(collector, slot, number)
) STRICT;
CREATE INDEX IF NOT EXISTS observations_window ON observations(slot, collector, number DESC);
CREATE TABLE IF NOT EXISTS reviews (
  digest TEXT PRIMARY KEY,
  report TEXT NOT NULL,
  created INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  time INTEGER NOT NULL,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  details TEXT NOT NULL
) STRICT;
`;

const PERMIT_SCHEMA = `
CREATE TABLE IF NOT EXISTS permits (
  id TEXT PRIMARY KEY,
  digest TEXT NOT NULL,
  document TEXT NOT NULL,
  site TEXT NOT NULL,
  network_digest TEXT NOT NULL,
  plan_id TEXT NOT NULL,
  plan_digest TEXT NOT NULL,
  applicant TEXT NOT NULL,
  order_ref TEXT,
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('requested', 'approved', 'withdrawn', 'closed')),
  valid_from INTEGER NOT NULL,
  valid_through INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  approved_at INTEGER,
  approver TEXT,
  check_digest TEXT,
  approval_digest TEXT,
  approval_basis TEXT,
  withdrawn_at INTEGER,
  withdraw_reason TEXT,
  closed_at INTEGER,
  close_note TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS permits_status ON permits(status, valid_from);
CREATE TABLE IF NOT EXISTS permit_extensions (
  id INTEGER PRIMARY KEY,
  permit_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  requested_at INTEGER NOT NULL,
  applicant TEXT NOT NULL,
  reason TEXT NOT NULL,
  order_ref TEXT,
  requested_through INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('requested', 'approved', 'rejected')),
  decided_at INTEGER,
  approver TEXT,
  decision_basis TEXT,
  final_through INTEGER,
  digest TEXT NOT NULL,
  UNIQUE(permit_id, seq)
) STRICT;
CREATE INDEX IF NOT EXISTS permit_extensions_permit ON permit_extensions(permit_id, seq);
`;

function atomic(db, begin, work) {
  db.exec(begin);
  try {
    const result = work();
    if (typeof result?.then === 'function') {
      throw new TypeError('Repository callbacks must be synchronous');
    }
    db.exec('COMMIT');
    return result;
  } catch (failure) {
    try {
      db.exec('ROLLBACK');
    } catch (rollback) {
      throw new AggregateError([failure, rollback], 'Cannot roll back review store');
    }
    throw failure;
  }
}

export function store(file) {
  const db = new DatabaseSync(file);
  try {
    db.exec('PRAGMA busy_timeout = 4000; PRAGMA foreign_keys = ON;');
    const version = db.prepare('PRAGMA user_version').get().user_version;
    ensure(version === 0 || version === 1 || version === 2, 'database_version', 'Unknown database version');
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    if (version === 0) {
      atomic(db, 'BEGIN IMMEDIATE', () => db.exec(SCHEMA + PERMIT_SCHEMA + ' PRAGMA user_version = 2;'));
    } else if (version === 1) {
      atomic(db, 'BEGIN IMMEDIATE', () => db.exec(PERMIT_SCHEMA + ' PRAGMA user_version = 2;'));
    }
  } catch (error) {
    db.close();
    throw error;
  }
  const statements = new Map();
  function query(sql) {
    if (!statements.has(sql)) {
      statements.set(sql, db.prepare(sql));
    }
    return statements.get(sql);
  }
  return {
    close: () => db.close(),
    write: (work) => atomic(db, 'BEGIN IMMEDIATE', work),
    read: (work) => atomic(db, 'BEGIN', work),
    get: (sql, ...fields) => query(sql).get(...fields),
    all: (sql, ...fields) => query(sql).all(...fields),
    run: (sql, ...fields) => query(sql).run(...fields),
  };
}

export function installation(q) {
  const state = q.get('SELECT * FROM installation');
  ensure(state, 'not_initialized', 'Initialize network and baseline policy first');
  return state;
}

export function appendEvent(q, time, kind, subject, details) {
  const prior = q.get('SELECT time FROM events ORDER BY id DESC LIMIT 1');
  ensure(!prior || time >= prior.time, 'event_clock', 'Clock precedes the last recorded event');
  q.run('INSERT INTO events(time, kind, subject, details) VALUES (?, ?, ?, ?)',
    time, kind, subject, JSON.stringify(details));
}

export function eventPage(q, after, limit) {
  return q.read(() => {
    const rows = q.all('SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?', after, limit + 1);
    const events = rows.slice(0, limit).map(({ details, ...item }) => ({ ...item, details: JSON.parse(details) }));
    return { events, next: events.at(-1)?.id ?? after, more: rows.length > limit };
  });
}
