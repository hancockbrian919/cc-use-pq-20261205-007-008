import { isIPv4 } from 'node:net';

export const MAX_MILLIS = Date.UTC(9999, 11, 31, 23, 59, 59, 999);
export const MAX_SERIAL = 2 ** 31 - 1;

export class PolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function check(condition, code, message) {
  if (!condition) {
    throw new PolicyError(code, message);
  }
}

export function fields(value, keys, place) {
  check(value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key)),
  'invalid_shape', `${place} needs fields ${keys.join(', ')}`);
}

export function id(value, place) {
  check(typeof value === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(value),
    'invalid_id', `${place} is not a valid identifier`);
  return value;
}

export function integer(value, min, max, place) {
  check(Number.isSafeInteger(value) && !Object.is(value, -0) && value >= min && value <= max,
    'invalid_number', `${place} must be an integer between ${min} and ${max}`);
  return value;
}

export function textNumber(value, min, max, place) {
  check(typeof value === 'string' && /^(0|[1-9][0-9]*)$/.test(value),
    'invalid_number', `${place} must contain decimal digits`);
  return integer(Number(value), min, max, place);
}

export function timestamp(value, place) {
  return integer(value, 1, MAX_MILLIS, place);
}

export function items(value, limit, place) {
  check(Array.isArray(value) && value.length <= limit,
    'invalid_list', `${place} exceeds its permitted size`);
  return value;
}

export function sortedUnique(values, key, place) {
  const sorted = values.slice().sort((left, right) => key(left) < key(right) ? -1
    : key(left) > key(right) ? 1 : 0);
  check(sorted.every((value, i) => i === 0 || key(value) !== key(sorted[i - 1])),
    'duplicate_identity', `${place} contains a duplicate`);
  return sorted;
}

export function hostname(value, place) {
  check(typeof value === 'string' && value.length > 0 && value.length <= 253 &&
    value.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)),
  'invalid_name', `${place} must be a lowercase DNS name without a terminal dot`);
  return value;
}

export function inZone(name, zone) {
  return name === zone || name.endsWith('.' + zone);
}

export function ipv4(value) {
  check(typeof value === 'string' && isIPv4(value), 'invalid_address', 'Use a canonical IPv4 address');
  return value;
}

export function fixedBase64(value, size, place) {
  check(typeof value === 'string' && value.length === 4 * Math.ceil(size / 3),
    'invalid_encoding', `${place} must use canonical base64`);
  const bytes = Buffer.from(value, 'base64');
  check(bytes.length === size && bytes.toString('base64') === value,
    'invalid_encoding', `${place} must use canonical base64`);
  return bytes;
}
