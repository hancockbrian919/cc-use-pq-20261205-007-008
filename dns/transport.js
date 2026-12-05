import { createSocket } from 'node:dgram';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { check, id } from '../policy/shape.js';
import { DnsFormat, MAX_DNS_MESSAGE, MAX_TCP_PENDING, parseQuery } from './query.js';
import { encodeError, encodeReply } from './reply.js';

export const HOST = '127.0.0.1';

function processDatagram(station, profile, transport, data, onError) {
  let query;
  try {
    query = parseQuery(data);
  } catch (error) {
    if (error instanceof DnsFormat) {
      return encodeError(data, error.rcode);
    }
    onError(error);
    return encodeError(data, 2);
  }
  if (query === null) {
    return null;
  }
  try {
    return encodeReply(query, station.resolve(profile, query, transport), transport);
  } catch (error) {
    onError(error);
    return encodeError(data, 2);
  }
}

function tcpSession(socket, answer, onError) {
  let pending = Buffer.alloc(0);
  socket.setTimeout(5000, () => socket.destroy());
  socket.on('error', onError);
  socket.on('data', (chunk) => {
    if (pending.length + chunk.length > MAX_TCP_PENDING) {
      socket.destroy();
      return;
    }
    pending = Buffer.concat([pending, chunk]);
    let offset = 0;
    while (pending.length - offset >= 2) {
      const wanted = pending.readUInt16BE(offset);
      if (wanted < 12 || wanted > MAX_DNS_MESSAGE) {
        socket.destroy();
        return;
      }
      if (pending.length - offset < wanted + 2) {
        break;
      }
      const reply = answer(pending.subarray(offset + 2, offset + 2 + wanted));
      offset += wanted + 2;
      if (reply) {
        const sized = Buffer.alloc(2);
        sized.writeUInt16BE(reply.length);
        const written = socket.write(Buffer.concat([sized, reply]));
        if (!written && socket.writableLength > MAX_TCP_PENDING) {
          socket.destroy();
          return;
        }
      }
    }
    pending = pending.subarray(offset);
  });
}

function closeTcp(server, sockets) {
  for (const socket of sockets) {
    socket.destroy();
  }
  return server.listening ? new Promise((resolve) => server.close(resolve)) : Promise.resolve();
}

function closeUdp(server) {
  return new Promise((resolve, reject) => {
    try {
      server.close(resolve);
    } catch (error) {
      if (error.code === 'ERR_SOCKET_DGRAM_NOT_RUNNING') {
        resolve();
      } else {
        reject(error);
      }
    }
  });
}

export async function listenProfile(station, profileName, port, onError = console.error) {
  const profile = id(profileName, 'listener profile');
  const sockets = new Set();
  const udp = createSocket('udp4');
  const tcp = createServer((socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    tcpSession(socket, (data) => processDatagram(station, profile, 'tcp', data, onError), onError);
  });
  tcp.maxConnections = 32;
  try {
    const udpListening = once(udp, 'listening');
    udp.bind(port, HOST);
    await udpListening;
    const local = udp.address().port;
    const tcpListening = once(tcp, 'listening');
    tcp.listen(local, HOST);
    await tcpListening;
    udp.on('error', onError);
    tcp.on('error', onError);
    udp.on('message', (data, source) => {
      const response = processDatagram(station, profile, 'udp', data, onError);
      if (response) {
        udp.send(response, source.port, source.address, (error) => {
          if (error) {
            onError(error);
          }
        });
      }
    });
    return {
      profile, host: HOST, port: local, close: () => Promise.all([closeTcp(tcp, sockets), closeUdp(udp)]),
    };
  } catch (error) {
    await Promise.all([closeTcp(tcp, sockets), closeUdp(udp)]);
    throw error;
  }
}

export async function launchProfiles(station, profiles, onError) {
  const ids = profiles.map(({ profile }) => profile);
  check(ids.length > 0 && ids.length <= 32 && new Set(ids).size === ids.length,
    'invalid_listeners', 'Specify 1 to 32 different listener profiles');
  const started = [];
  try {
    for (const { profile, port } of profiles) {
      started.push(await listenProfile(station, profile, port, onError));
    }
    return {
      endpoints: started.map(({ profile, host, port }) => ({ profile, host, port })),
      close: () => Promise.all(started.map((listener) => listener.close())),
    };
  } catch (error) {
    await Promise.all(started.map((listener) => listener.close()));
    throw error;
  }
}
