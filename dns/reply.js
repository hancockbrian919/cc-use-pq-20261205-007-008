import { hostname, integer } from '../policy/shape.js';
import { MAX_DNS_MESSAGE, STANDARD_UDP } from './query.js';

function nameBytes(name) {
  const parts = name.split('.').map((label) => {
    const text = Buffer.from(label, 'ascii');
    return Buffer.concat([Buffer.of(text.length), text]);
  });
  return Buffer.concat([...parts, Buffer.of(0)]);
}

function questionBytes(query) {
  const fields = Buffer.alloc(4);
  fields.writeUInt16BE(query.type, 0);
  fields.writeUInt16BE(query.klass, 2);
  return Buffer.concat([nameBytes(query.original), fields]);
}

function optBytes(max) {
  const entry = Buffer.alloc(11);
  entry.writeUInt16BE(41, 1);
  entry.writeUInt16BE(max, 3);
  return entry;
}

function answer(address, ttl) {
  const data = Buffer.alloc(16);
  data.writeUInt16BE(0xc00c, 0);
  data.writeUInt16BE(1, 2);
  data.writeUInt16BE(1, 4);
  data.writeUInt32BE(ttl, 6);
  data.writeUInt16BE(4, 10);
  Buffer.from(address.split('.').map(Number)).copy(data, 12);
  return data;
}

export function encodeQuery({ id, name, type = 1, klass = 1, max = null }) {
  hostname(name.toLowerCase(), 'name');
  integer(id, 0, 65535, 'transaction id');
  integer(type, 1, 65535, 'qtype');
  integer(klass, 1, 65535, 'qclass');
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id);
  header.writeUInt16BE(0x100, 2);
  header.writeUInt16BE(1, 4);
  const extra = max === null ? [] : [optBytes(integer(max, 512, 65535, 'EDNS size'))];
  header.writeUInt16BE(extra.length, 10);
  return Buffer.concat([header, questionBytes({ original: name, type, klass }), ...extra]);
}

function replyHeader(id, rd, aa, tc, code) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id);
  const flags = 0x8000 | (rd ? 0x0100 : 0) | (aa ? 0x0400 : 0) | (tc ? 0x0200 : 0) | code;
  header.writeUInt16BE(flags, 2);
  return header;
}

export function encodeReply(query, decision, transport) {
  const question = questionBytes(query);
  const options = query.edns ? optBytes(query.edns.max) : Buffer.alloc(0);
  const budget = transport === 'tcp' ? MAX_DNS_MESSAGE : (query.edns?.max ?? STANDARD_UDP);
  const length = 12 + question.length + decision.addresses.length * 16 + options.length;
  const truncated = length > budget;
  const records = truncated ? [] : decision.addresses.map((address) => answer(address, decision.ttl));
  const header = replyHeader(query.id, query.recursionDesired, decision.authoritative, truncated, decision.rcode);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(records.length, 6);
  header.writeUInt16BE(query.edns ? 1 : 0, 10);
  return Buffer.concat([header, question, ...records, options]);
}

export function encodeError(packet, code) {
  return replyHeader(packet.readUInt16BE(0), Boolean(packet.readUInt16BE(2) & 0x100), false, false, code);
}
