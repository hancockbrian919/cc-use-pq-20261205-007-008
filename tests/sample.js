import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { signPolicy } from '../policy/document.js';
import { createStation } from '../station/service.js';

export const START = 1_798_000_020_000;
export const NAME = 'north-desk';
export const VISITOR = 'visitor';
export const STAFF = 'staff';
export const BOARD = 'board.public.event.test';
export const CHECKIN = 'panel.staff.event.test';

export function policy(serial = 1, options = {}) {
  const notBefore = options.notBefore ?? START - 2000;
  const notAfter = options.notAfter ?? START + 120_000;
  const profiles = [{ id: VISITOR, zones: ['public.event.test'] },
    { id: STAFF, zones: ['staff.event.test', 'public.event.test'] }];
  function record(profile, name, address) {
    return { profile, name, ttl: 90, startsAt: notBefore, endsAt: notAfter, addresses: [address] };
  }
  const records = [
    record(VISITOR, BOARD, serial === 1 ? '192.0.2.10' : '192.0.2.20'),
    record(STAFF, BOARD, '192.0.2.11'),
    record(STAFF, CHECKIN, '192.0.2.15'),
  ];
  return { version: 1, station: NAME, serial, notBefore, notAfter, profiles, records, ...options };
}

export function lab(t, { started = true } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'station-test-'));
  const database = join(root, 'test.sqlite');
  const keys = generateKeyPairSync('ed25519');
  let time = START;
  const settings = { database, name: NAME, key: keys.publicKey, clock: () => time };
  let station = createStation(settings);
  t.after(() => {
    station.close();
    rmSync(root, { recursive: true, force: true });
  });
  const envelope = (raw = policy()) => signPolicy(raw, keys.privateKey);
  if (started) {
    station.stage(envelope());
    station.activate({ serial: 1, expectedActive: null });
  }
  return {
    root, database, keys, settings, envelope,
    get station() { return station; },
    time(value) { time = value; },
    reopen() {
      station.close();
      station = createStation(settings);
      return station;
    },
  };
}
