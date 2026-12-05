import { check } from '../policy/shape.js';

function questionEnd(data) {
  let offset = 12;
  while (true) {
    check(offset < data.length, 'bad_reply', 'Reply question is incomplete');
    const length = data[offset++];
    if (!length) {
      break;
    }
    check(length <= 63 && offset + length < data.length, 'bad_reply', 'Invalid reply question label');
    offset += length;
  }
  check(offset + 4 <= data.length, 'bad_reply', 'Incomplete reply question fields');
  return offset + 4;
}

export function summarizeReply(data, expectedId) {
  check(data.length >= 12 && data.readUInt16BE(0) === expectedId
    && (data.readUInt16BE(2) & 0x8000), 'bad_reply', 'Unexpected DNS reply header');
  const flags = data.readUInt16BE(2);
  const questions = data.readUInt16BE(4);
  const answers = data.readUInt16BE(6);
  const authorities = data.readUInt16BE(8);
  const additional = data.readUInt16BE(10);
  const addresses = [];
  let ttl = null;
  check(questions <= 1 && authorities === 0 && additional <= 1
    && (questions > 0 || answers === 0), 'bad_reply', 'Invalid reply section counts');
  let offset = questions ? questionEnd(data) : 12;
  for (let i = 0; i < answers; i++) {
    check(offset + 16 <= data.length && data.readUInt16BE(offset) === 0xc00c &&
      data.readUInt16BE(offset + 2) === 1 && data.readUInt16BE(offset + 4) === 1
      && data.readUInt16BE(offset + 10) === 4, 'bad_reply', 'Unexpected reply resource record');
    const nextTTL = data.readUInt32BE(offset + 6);
    ttl = ttl === null ? nextTTL : Math.min(ttl, nextTTL);
    addresses.push([...data.subarray(offset + 12, offset + 16)].join('.'));
    offset += 16;
  }
  if (additional) {
    check(offset + 11 === data.length && data[offset] === 0 && data.readUInt16BE(offset + 1) === 41
      && data.readUInt16BE(offset + 9) === 0, 'bad_reply', 'Unrecognized extra reply data');
    offset += 11;
  }
  check(offset === data.length, 'bad_reply', 'Trailing data after last record');
  return {
    id: expectedId, rcode: flags & 15, truncated: Boolean(flags & 0x200),
    authoritative: Boolean(flags & 0x400), recursionAvailable: Boolean(flags & 0x80), ttl, addresses,
  };
}
