import { createPrivateKey, createPublicKey } from 'node:crypto';
import { openSync, closeSync, fstatSync, readSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { ask } from '../dns/client.js';
import { launchProfiles } from '../dns/transport.js';
import { signPolicy } from '../policy/document.js';
import { check, id, MAX_SERIAL, MAX_MILLIS, textNumber } from '../policy/shape.js';
import { createStation } from '../station/service.js';

const string = { type: 'string' };
const stationOptions = { database: string, station: string, 'public-key': string };
const stationFields = Object.keys(stationOptions);

function readBounded(path, cap) {
  const handle = openSync(path, 'r');
  try {
    const stat = fstatSync(handle);
    check(stat.isFile() && stat.size <= cap, 'invalid_file', 'Input must be a regular file within the allowed size');
    const bytes = Buffer.alloc(stat.size + 1);
    let end = 0;
    while (end < bytes.length) {
      const count = readSync(handle, bytes, end, bytes.length - end);
      if (!count) {
        break;
      }
      end += count;
    }
    check(end === stat.size, 'file_changed', 'Input length changed while reading');
    return bytes.subarray(0, end);
  } finally {
    closeSync(handle);
  }
}

function jsonFile(path) {
  const data = readBounded(path, 512 * 1024);
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data));
}

function flags(args, options, mandatory) {
  const { values } = parseArgs({ args, options });
  for (const field of mandatory) {
    check(values[field], 'missing_argument', `Provide --${field}`);
  }
  return values;
}

function integer(value, min, max, place) {
  return textNumber(value, min, max, place);
}

const serial = (value, place = 'serial') => integer(value, 1, MAX_SERIAL, place);
const time = (value, place) => integer(value, 1, MAX_MILLIS, place);

function output(value) {
  process.stdout.write(JSON.stringify(value) + '\n');
}

function stationFor(values) {
  return createStation({
    database: values.database, name: values.station,
    key: createPublicKey(readBounded(values['public-key'], 8192)),
  });
}

const tasks = {
  stage: {
    options: { input: string }, mandatory: ['input'],
    run: (station, args) => station.stage(jsonFile(args.input)),
  },
  activate: {
    options: { serial: string, expects: string }, mandatory: ['serial', 'expects'],
    run: (station, args) => station.activate({
      serial: serial(args.serial),
      expectedActive: args.expects === 'none' ? null : serial(args.expects, 'expects'),
    }),
  },
  withdraw: {
    options: { serial: string, reason: string }, mandatory: ['serial', 'reason'],
    run: (station, args) => station.withdraw({ serial: serial(args.serial), reason: args.reason }),
  },
  status: { options: {}, mandatory: [], run: (station) => station.status() },
  changes: {
    options: { after: string, limit: string }, mandatory: [],
    run: (station, args) => station.changes(integer(args.after ?? '0', 0, Number.MAX_SAFE_INTEGER, 'after'),
      integer(args.limit ?? '25', 1, 100, 'limit')),
  },
  counters: {
    options: { from: string, through: string, profile: string }, mandatory: ['from', 'through'],
    run: (station, args) => station.counters(time(args.from, 'from'), time(args.through, 'through'), args.profile),
  },
  preview: {
    options: { at: string }, mandatory: ['at'],
    run: (station, args) => station.preview(time(args.at, 'at')),
  },
  revision: {
    options: { serial: string }, mandatory: ['serial'],
    run: (station, args) => station.revision(serial(args.serial)),
  },
  explain: {
    options: { name: string, profile: string, type: string }, mandatory: ['name', 'profile'],
    run: (station, args) => station.explain({
      name: args.name.toLowerCase(), profile: args.profile, type: integer(args.type ?? '1', 1, 65535, 'type'),
    }),
  },
  audit: {
    options: {}, mandatory: [],
    run(station) {
      const result = station.audit();
      if (!result.consistent) {
        process.exitCode = 1;
      }
      return result;
    },
  },
};

function admin(command, args) {
  const task = tasks[command];
  const options = flags(args, { ...stationOptions, ...task.options }, [...stationFields, ...task.mandatory]);
  const station = stationFor(options);
  try {
    output(task.run(station, options));
  } finally {
    station.close();
  }
}

function listener(value) {
  const parts = value.split(':');
  check(parts.length === 2, 'invalid_listener', 'Use profile:port');
  return { profile: id(parts[0], 'listener profile'), port: integer(parts[1], 0, 65535, 'listener port') };
}

async function serve(args) {
  const options = flags(args, { ...stationOptions, listen: { ...string, multiple: true } },
    [...stationFields, 'listen']);
  const station = stationFor(options);
  let network;
  try {
    network = await launchProfiles(station, options.listen.map(listener));
    output({ station: options.station, endpoints: network.endpoints });
  } catch (error) {
    station.close();
    throw error;
  }
  const interval = setInterval(() => {
    try {
      station.flush();
    } catch (error) {
      console.error(error.message);
    }
  }, 2000);
  const stop = async () => {
    process.removeListener('SIGTERM', stop);
    process.removeListener('SIGINT', stop);
    clearInterval(interval);
    try {
      await network.close();
      station.close();
    } catch (error) {
      console.error(error.message);
      process.exitCode = 1;
    }
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

async function query(args) {
  const values = flags(args, { port: string, name: string, type: string, edns: string, transport: string }, ['port', 'name']);
  output(await ask({
    port: integer(values.port, 1, 65535, 'port'),
    name: values.name,
    type: integer(values.type ?? '1', 1, 65535, 'type'),
    max: values.edns === undefined ? null : integer(values.edns, 512, 65535, 'edns'),
    transport: values.transport,
  }));
}

function sign(args) {
  const values = flags(args, { input: string, 'private-key': string }, ['input', 'private-key']);
  output(signPolicy(jsonFile(values.input), createPrivateKey(readBounded(values['private-key'], 8192))));
}

try {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === '--help') {
    process.stdout.write('展区 DNS 解析台: serve | sign | query | stage | activate | withdraw | status | changes | counters | preview | revision | explain | audit\n');
  } else if (command === 'serve') {
    await serve(args);
  } else if (command === 'query') {
    await query(args);
  } else if (command === 'sign') {
    sign(args);
  } else if (Object.hasOwn(tasks, command)) {
    admin(command, args);
  } else {
    throw new Error('Unknown station command');
  }
} catch (error) {
  process.stderr.write(`${error.code ? error.code + ': ' : ''}${error.message}\n`);
  process.exitCode = 1;
}
