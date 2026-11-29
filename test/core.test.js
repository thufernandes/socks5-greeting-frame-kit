import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  SOCKS5_VERSION,
  METHOD_NO_AUTH,
  METHOD_GSSAPI,
  METHOD_USERNAME_PASSWORD,
  METHOD_NO_ACCEPTABLE,
  Socks5GreetingError,
  encodeGreeting,
  decodeGreeting,
  encodeMethodSelection,
  decodeMethodSelection,
  selectMethod,
} from '../src/index.js';

test('encodeGreeting produces version, count, and methods', () => {
  const bytes = encodeGreeting([METHOD_NO_AUTH, METHOD_USERNAME_PASSWORD]);
  assert.deepEqual(Array.from(bytes), [0x05, 0x02, 0x00, 0x02]);
});

test('encodeGreeting accepts a Uint8Array', () => {
  const bytes = encodeGreeting(Uint8Array.from([METHOD_GSSAPI]));
  assert.deepEqual(Array.from(bytes), [0x05, 0x01, 0x01]);
});

test('encodeGreeting rejects an empty method list', () => {
  assert.throws(() => encodeGreeting([]), Socks5GreetingError);
});

test('encodeGreeting rejects more than 255 methods', () => {
  const tooMany = new Array(256).fill(METHOD_NO_AUTH);
  assert.throws(() => encodeGreeting(tooMany), Socks5GreetingError);
});

test('encodeGreeting rejects out-of-range method bytes', () => {
  assert.throws(() => encodeGreeting([256]), Socks5GreetingError);
  assert.throws(() => encodeGreeting([-1]), Socks5GreetingError);
  assert.throws(() => encodeGreeting([1.5]), Socks5GreetingError);
});

test('decodeGreeting round-trips an encoded greeting', () => {
  const original = [METHOD_NO_AUTH, METHOD_GSSAPI, METHOD_USERNAME_PASSWORD];
  const decoded = decodeGreeting(encodeGreeting(original));
  assert.equal(decoded.version, SOCKS5_VERSION);
  assert.deepEqual(decoded.methods, original);
});

test('decodeGreeting ignores trailing bytes beyond NMETHODS', () => {
  const decoded = decodeGreeting([0x05, 0x01, 0x00, 0xaa, 0xbb]);
  assert.deepEqual(decoded.methods, [0x00]);
});

test('decodeGreeting rejects a truncated header', () => {
  assert.throws(() => decodeGreeting([0x05]), Socks5GreetingError);
});

test('decodeGreeting rejects the wrong version', () => {
  assert.throws(() => decodeGreeting([0x04, 0x01, 0x00]), Socks5GreetingError);
});

test('decodeGreeting rejects zero methods', () => {
  assert.throws(() => decodeGreeting([0x05, 0x00]), Socks5GreetingError);
});

test('decodeGreeting rejects a short method list', () => {
  assert.throws(
    () => decodeGreeting([0x05, 0x03, 0x00, 0x01]),
    Socks5GreetingError
  );
});

test('encodeMethodSelection writes version and method', () => {
  assert.deepEqual(
    Array.from(encodeMethodSelection(METHOD_USERNAME_PASSWORD)),
    [0x05, 0x02]
  );
});

test('encodeMethodSelection writes the no-acceptable sentinel', () => {
  assert.deepEqual(
    Array.from(encodeMethodSelection(METHOD_NO_ACCEPTABLE)),
    [0x05, 0xff]
  );
});

test('encodeMethodSelection rejects out-of-range bytes', () => {
  assert.throws(() => encodeMethodSelection(256), Socks5GreetingError);
  assert.throws(() => encodeMethodSelection(-1), Socks5GreetingError);
});

test('decodeMethodSelection round-trips an encoded reply', () => {
  const decoded = decodeMethodSelection(encodeMethodSelection(METHOD_GSSAPI));
  assert.equal(decoded.version, SOCKS5_VERSION);
  assert.equal(decoded.method, METHOD_GSSAPI);
});

test('decodeMethodSelection rejects a truncated reply', () => {
  assert.throws(() => decodeMethodSelection([0x05]), Socks5GreetingError);
});

test('decodeMethodSelection rejects the wrong version', () => {
  assert.throws(
    () => decodeMethodSelection([0x04, 0x00]),
    Socks5GreetingError
  );
});

test('selectMethod prefers the first supported method', () => {
  const chosen = selectMethod(
    [METHOD_GSSAPI, METHOD_USERNAME_PASSWORD],
    [METHOD_NO_AUTH, METHOD_USERNAME_PASSWORD]
  );
  assert.equal(chosen, METHOD_USERNAME_PASSWORD);
});

test('selectMethod returns the sentinel when nothing matches', () => {
  const chosen = selectMethod([METHOD_GSSAPI], [METHOD_NO_AUTH]);
  assert.equal(chosen, METHOD_NO_ACCEPTABLE);
});

test('selectMethod ignores preferred methods the client did not offer', () => {
  const chosen = selectMethod([METHOD_NO_AUTH], [METHOD_GSSAPI, METHOD_NO_AUTH]);
  assert.equal(chosen, METHOD_NO_AUTH);
});
