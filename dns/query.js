import { hostname } from '../policy/shape.js';

export const STANDARD_UDP = 512;
export const MAX_DNS_MESSAGE = 1232;
export const MAX_TCP_PENDING = 8192;
const HEADER_SIZE = 12;
const TYPE_OPT = 41;

export class DnsFormat extends Error {
  constructor(message, rcode = 1) {
    super(message);
    this.rcode = rcode;
  }
}

function wire(condition, message, rcode) {
  if (!condition) {
    throw new DnsFormat(message, rcode);
  }
}

function questionAt(data) {
  const labels = [];
  let cursor = HEADER_SIZE;
  while (true) {
    wire(cursor < data.length, 'Incomplete question name');
    const size = data[cursor++];
    if (size === 0) {
      break;
    }
    wire(size <= 63 && cursor + size < data.length && cursor + size <= HEADER_SIZE + 254,
      'Invalid label length or compressed question');
    const bytes = data.subarray(cursor, cursor + size);
    wire(bytes.every((value) => value < 128), 'Question labels must use ASCII');
    labels.push(bytes.toString('ascii'));
    cursor += size;
  }
  wire(cursor + 4 <= data.length, 'Question is incomplete');
  const question = { original: labels.join('.'), name: labels.join('.').toLowerCase(),
    type: data.readUInt16BE(cursor), klass: data.readUInt16BE(cursor + 2) };
  try {
    hostname(question.name, 'question');
  } catch {
    throw new DnsFormat('Question must be an ASCII host name');
  }
  return { question, cursor: cursor + 4 };
}

function udpOptions(data, cursor, count) {
  if (count === 0) {
    wire(cursor === data.length, 'Unexpected payload after question');
    return null;
  }
  wire(count === 1 && cursor + 11 <= data.length && data[cursor] === 0
    && data.readUInt16BE(cursor + 1) === TYPE_OPT, 'Invalid EDNS section');
  wire(data[cursor + 5] === 0 && data[cursor + 6] === 0,
    'Unsupported EDNS version or extended response code');
  wire((data.readUInt16BE(cursor + 7) & 0x7fff) === 0, 'Unknown EDNS flag');
  const length = data.readUInt16BE(cursor + 9);
  wire(cursor + 11 + length === data.length, 'EDNS data length mismatch');
  let offset = cursor + 11;
  while (offset < data.length) {
    wire(offset + 4 <= data.length, 'EDNS option header is incomplete');
    const optionLength = data.readUInt16BE(offset + 2);
    offset += 4 + optionLength;
    wire(offset <= data.length, 'EDNS option data is incomplete');
  }
  return {
    max: Math.max(STANDARD_UDP, Math.min(data.readUInt16BE(cursor + 3), MAX_DNS_MESSAGE)),
  };
}

export function parseQuery(data) {
  if (data.length < 4) {
    return null;
  }
  const flags = data.readUInt16BE(2);
  if (flags & 0x8000) {
    return null;
  }
  wire(data.length >= HEADER_SIZE && data.length <= MAX_DNS_MESSAGE, 'Invalid DNS message size');
  wire((flags & 0x7800) === 0, 'Only standard queries are supported', 4);
  wire((flags & ~0x0130) === 0, 'Invalid flags in a query');
  wire(data.readUInt16BE(4) === 1 && data.readUInt16BE(6) === 0
    && data.readUInt16BE(8) === 0, 'Expected one question and no answers or authorities');
  const { question, cursor } = questionAt(data);
  return {
    id: data.readUInt16BE(0), recursionDesired: Boolean(flags & 0x100), ...question,
    edns: udpOptions(data, cursor, data.readUInt16BE(10)),
  };
}
