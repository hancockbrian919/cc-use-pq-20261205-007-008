import { randomInt } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { createConnection } from 'node:net';
import { check, integer } from '../policy/shape.js';
import { encodeQuery } from './reply.js';
import { MAX_DNS_MESSAGE } from './query.js';
import { summarizeReply } from './summary.js';
import { HOST } from './transport.js';

const TIMEOUT = 2500;

export function requestUdp(port, payload) {
  return new Promise((resolve, reject) => {
    const socket = createSocket('udp4');
    let settled = false;
    const timeout = setTimeout(() => finish(new Error('UDP query timed out')), TIMEOUT);
    function finish(error, data) {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timeout);
      socket.close();
      if (error) {
        reject(error);
      } else {
        resolve(data);
      }
    }
    socket.once('error', finish);
    socket.once('message', (data) => finish(null, data));
    socket.connect(port, HOST, () => socket.send(payload, (error) => {
      if (error) {
        finish(error);
      }
    }));
  });
}

export function requestTcp(port, payload) {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host: HOST, port });
    const size = Buffer.alloc(2);
    size.writeUInt16BE(payload.length);
    socket.setTimeout(TIMEOUT, () => socket.destroy(new Error('TCP query timed out')));
    socket.once('connect', () => socket.write(Buffer.concat([size, payload])));
    socket.once('error', reject);
    socket.once('close', () => reject(new Error('DNS TCP response closed early')));
    let pending = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      pending = Buffer.concat([pending, chunk]);
      if (pending.length < 2) {
        return;
      }
      const expected = pending.readUInt16BE(0);
      if (expected < 12 || expected > MAX_DNS_MESSAGE || pending.length > expected + 2) {
        socket.destroy(new Error('Invalid TCP query response size'));
      } else if (pending.length === expected + 2) {
        resolve(pending.subarray(2));
        socket.destroy();
      }
    });
  });
}

export async function ask({ port, name, type = 1, max = null, transport = 'auto' }) {
  integer(port, 1, 65535, 'port');
  check(['auto', 'udp', 'tcp'].includes(transport), 'invalid_transport', 'Use auto, udp or tcp');
  const id = randomInt(65536);
  const wire = encodeQuery({ id, name, type, max });
  const firstTransport = transport === 'tcp' ? 'tcp' : 'udp';
  const first = summarizeReply(await (firstTransport === 'tcp' ? requestTcp(port, wire) : requestUdp(port, wire)), id);
  if (first.truncated && transport === 'auto') {
    return { ...summarizeReply(await requestTcp(port, wire), id), transport: 'tcp', retried: true };
  }
  return { ...first, transport: firstTransport, retried: false };
}
