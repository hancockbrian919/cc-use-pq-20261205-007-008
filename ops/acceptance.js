import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { ask } from '../dns/client.js';

const directory = mkdtempSync(join(tmpdir(), 'exhibit-station-'));
const signing = generateKeyPairSync('ed25519');
const publicFile = join(directory, 'policy-public.pem');
const privateFile = join(directory, 'policy-private.pem');
writeFileSync(publicFile, signing.publicKey.export({ format: 'pem', type: 'spki' }));
writeFileSync(privateFile, signing.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
const started = Date.now() - 5000;
const finish = started + 280_000;
const wideName = ['a'.repeat(60), 'b'.repeat(40), 'public', 'event', 'test'].join('.');
const place = [
  { name: 'gallery', database: join(directory, 'gallery.sqlite'), process: null },
  { name: 'library', database: join(directory, 'library.sqlite'), process: null },
];

function options(item) {
  return ['--station', item.name, '--database', item.database, '--public-key', publicFile];
}

function cli(args) {
  const result = spawnSync(process.execPath, ['ops/cli.js', ...args], { encoding: 'utf8', timeout: 5000 });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

function issue(item, serial) {
  const profile = [{ id: 'visitor', zones: ['public.event.test'] }, { id: 'staff', zones: ['staff.event.test'] }];
  const records = [
    { profile: 'visitor', name: 'schedule.public.event.test', ttl: 30, startsAt: started, endsAt: finish,
      addresses: [serial === 1 ? '192.0.2.8' : '192.0.2.18'] },
    { profile: 'staff', name: 'display.staff.event.test', ttl: 90, startsAt: started, endsAt: finish,
      addresses: ['192.0.2.40'] },
    { profile: 'visitor', name: wideName, ttl: 60, startsAt: started, endsAt: finish,
      addresses: Array.from({ length: 24 }, (_, index) => `198.51.100.${index + 1}`) },
  ];
  const path = join(directory, `${item.name}-${serial}.json`);
  const sealedPath = join(directory, `${item.name}-${serial}-signed.json`);
  writeFileSync(path, JSON.stringify({
    version: 1, station: item.name, serial, notBefore: started, notAfter: finish, profiles: profile, records,
  }));
  writeFileSync(sealedPath, JSON.stringify(cli(['sign', '--input', path, '--private-key', privateFile])));
  return sealedPath;
}

async function boot(item) {
  const child = spawn(process.execPath, ['ops/cli.js', 'serve', ...options(item),
    '--listen', 'visitor:0', '--listen', 'staff:0'], { stdio: ['ignore', 'pipe', 'inherit'] });
  item.process = child;
  const result = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Station did not start')), 4000);
    let text = '';
    child.once('error', reject);
    child.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Station exited with ${code}`));
    });
    child.stdout.on('data', (chunk) => {
      text += chunk;
      if (text.includes('\n')) {
        clearTimeout(timeout);
        try {
          resolve(JSON.parse(text.split('\n')[0]));
        } catch (error) {
          reject(error);
        }
      }
    });
  });
  item.ports = Object.fromEntries(result.endpoints.map((entry) => [entry.profile, entry.port]));
}

async function halt(item) {
  const child = item.process;
  if (child && child.exitCode === null && child.signalCode === null) {
    const done = once(child, 'exit');
    child.kill('SIGTERM');
    const [code, signal] = await done;
    assert.equal(code, 0);
    assert.equal(signal, null);
  }
  item.process = null;
}

function admin(item, command, args = []) {
  return cli([command, ...options(item), ...args]);
}

async function publicAnswer(item) {
  return ask({ port: item.ports.visitor, name: 'schedule.public.event.test' });
}

try {
  for (const item of place) {
    admin(item, 'stage', ['--input', issue(item, 1)]);
    admin(item, 'activate', ['--serial', '1', '--expects', 'none']);
    await boot(item);
    assert.deepEqual((await publicAnswer(item)).addresses, ['192.0.2.8']);
  }
  const [gallery, library] = place;
  assert.equal((await ask({ port: gallery.ports.visitor, name: 'display.staff.event.test' })).rcode, 5);
  assert.deepEqual((await ask({ port: gallery.ports.staff, name: 'display.staff.event.test' })).addresses, ['192.0.2.40']);
  admin(gallery, 'stage', ['--input', issue(gallery, 2)]);
  const changes = admin(gallery, 'preview', ['--at', String(Date.now())]);
  assert.equal(changes.impact.interruptedRecords, 1);
  assert.deepEqual((await publicAnswer(gallery)).addresses, ['192.0.2.8']);
  admin(gallery, 'activate', ['--serial', '2', '--expects', '1']);
  assert.deepEqual((await publicAnswer(gallery)).addresses, ['192.0.2.18']);
  assert.deepEqual((await publicAnswer(library)).addresses, ['192.0.2.8']);
  const wide = await ask({ port: gallery.ports.visitor, name: wideName });
  assert.equal(wide.transport, 'tcp');
  assert.equal(wide.addresses.length, 24);
  await halt(gallery);
  await boot(gallery);
  assert.deepEqual((await publicAnswer(gallery)).addresses, ['192.0.2.18']);
  admin(gallery, 'withdraw', ['--serial', '2', '--reason', 'event-ended']);
  assert.equal((await publicAnswer(gallery)).rcode, 2);
  assert.deepEqual((await publicAnswer(library)).addresses, ['192.0.2.8']);
  const audit = admin(gallery, 'audit');
  assert.equal(audit.consistent, true);
  assert.equal(audit.eventCount, 5);
  console.log(JSON.stringify({
    independentStations: place.length, venueIsolation: true, cutoverAfterRestart: true,
    withdrawnStationRcode: 2, alternateStation: '192.0.2.8', udpRetryTransport: wide.transport,
    durableChanges: audit.eventCount,
  }, null, 2));
} finally {
  await Promise.all(place.map(halt));
  rmSync(directory, { recursive: true, force: true });
}
