/**
 * SOCKS5 method-selection handshake framing.
 *
 * The greeting is the first thing a SOCKS5 client sends after the TCP
 * connection is established. It is a tiny, fixed-shape message:
 *
 *   +-----+----------+----------+
 *   | VER | NMETHODS | METHODS  |
 *   +-----+----------+----------+
 *   |  1  |    1     | 1 to 255 |
 *   +-----+----------+----------+
 *
 * VER is always 0x05 for SOCKS5. NMETHODS is the number of authentication
 * methods that follow. METHODS is a list of one-byte method identifiers.
 *
 * The server replies with a two-byte selection:
 *
 *   +-----+--------+
 *   | VER | METHOD |
 *   +-----+--------+
 *   |  1  |   1    |
 *   +-----+--------+
 *
 * METHOD is either one of the methods the client offered, or 0xFF to signal
 * that none of the offered methods is acceptable.
 *
 * This module deliberately works on byte arrays (Uint8Array) rather than
 * streams or sockets. Streams are the caller's concern; the framing rules are
 * small and easy to get subtly wrong, so they live here in isolation.
 */

/** SOCKS5 protocol version byte. */
export const SOCKS5_VERSION = 0x05;

/** Method identifier meaning "no authentication required". */
export const METHOD_NO_AUTH = 0x00;

/** Method identifier meaning "GSSAPI". */
export const METHOD_GSSAPI = 0x01;

/** Method identifier meaning "username/password". */
export const METHOD_USERNAME_PASSWORD = 0x02;

/** Method identifier sent by the server when no offered method is acceptable. */
export const METHOD_NO_ACCEPTABLE = 0xff;

const MAX_METHODS = 255;

/**
 * Thrown when a byte sequence cannot be interpreted as a valid greeting or
 * method-selection message.
 */
export class Socks5GreetingError extends Error {
  /**
   * @param {string} message human-readable description of the failure
   */
  constructor(message) {
    super(message);
    this.name = 'Socks5GreetingError';
  }
}

/**
 * Normalise an input into a Uint8Array view without copying when possible.
 *
 * Accepts Uint8Array, ArrayBuffer, or a plain Array of byte values. We do not
 * accept arbitrary iterables because the caller almost always has one of these
 * three concrete shapes, and accepting anything broader hides bugs.
 *
 * @param {Uint8Array|ArrayBuffer|number[]} input
 * @returns {Uint8Array}
 */
function asBytes(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (Array.isArray(input)) {
    return Uint8Array.from(input);
  }
  throw new Socks5GreetingError(
    'expected Uint8Array, ArrayBuffer, or number[]'
  );
}

/**
 * Encode a client greeting.
 *
 * @param {number[]|Uint8Array} methods one or more method identifiers
 * @returns {Uint8Array} the encoded greeting bytes
 * @throws {Socks5GreetingError} if there are no methods or more than 255
 */
export function encodeGreeting(methods) {
  const list = Array.from(methods, (m) => {
    if (!Number.isInteger(m) || m < 0 || m > 0xff) {
      throw new Socks5GreetingError(`method out of range: ${m}`);
    }
    return m;
  });

  if (list.length === 0) {
    throw new Socks5GreetingError('greeting must offer at least one method');
  }
  if (list.length > MAX_METHODS) {
    throw new Socks5GreetingError(
      `greeting may offer at most ${MAX_METHODS} methods`
    );
  }

  const out = new Uint8Array(2 + list.length);
  out[0] = SOCKS5_VERSION;
  out[1] = list.length;
  out.set(list, 2);
  return out;
}

/**
 * Decode a client greeting.
 *
 * The NMETHODS byte is authoritative: trailing bytes after the declared
 * methods are ignored, because a caller may be feeding us a larger buffer.
 * Bytes missing before the declared methods are complete are an error.
 *
 * @param {Uint8Array|ArrayBuffer|number[]} input
 * @returns {{version: number, methods: number[]}}
 * @throws {Socks5GreetingError} on malformed input
 */
export function decodeGreeting(input) {
  const bytes = asBytes(input);
  if (bytes.length < 2) {
    throw new Socks5GreetingError(
      `greeting needs at least 2 bytes, got ${bytes.length}`
    );
  }
  const version = bytes[0];
  if (version !== SOCKS5_VERSION) {
    throw new Socks5GreetingError(
      `unsupported SOCKS version: 0x${version.toString(16).padStart(2, '0')}`
    );
  }
  const nmethods = bytes[1];
  if (nmethods === 0) {
    throw new Socks5GreetingError('greeting declares zero methods');
  }
  if (bytes.length < 2 + nmethods) {
    throw new Socks5GreetingError(
      `greeting declares ${nmethods} methods but only ${bytes.length - 2} bytes remain`
    );
  }
  const methods = [];
  for (let i = 0; i < nmethods; i += 1) {
    methods.push(bytes[2 + i]);
  }
  return { version, methods };
}

/**
 * Encode a server method-selection reply.
 *
 * @param {number} method the chosen method, or METHOD_NO_ACCEPTABLE
 * @returns {Uint8Array} the encoded reply bytes
 * @throws {Socks5GreetingError} if method is not a byte
 */
export function encodeMethodSelection(method) {
  if (!Number.isInteger(method) || method < 0 || method > 0xff) {
    throw new Socks5GreetingError(`method out of range: ${method}`);
  }
  return Uint8Array.from([SOCKS5_VERSION, method]);
}

/**
 * Decode a server method-selection reply.
 *
 * @param {Uint8Array|ArrayBuffer|number[]} input
 * @returns {{version: number, method: number}}
 * @throws {Socks5GreetingError} on malformed input
 */
export function decodeMethodSelection(input) {
  const bytes = asBytes(input);
  if (bytes.length < 2) {
    throw new Socks5GreetingError(
      `method selection needs exactly 2 bytes, got ${bytes.length}`
    );
  }
  const version = bytes[0];
  if (version !== SOCKS5_VERSION) {
    throw new Socks5GreetingError(
      `unsupported SOCKS version: 0x${version.toString(16).padStart(2, '0')}`
    );
  }
  return { version, method: bytes[1] };
}

/**
 * Pick a method from the client's offer.
 *
 * Preference order follows the caller-supplied `preferred` array. Methods not
 * in `preferred` are never chosen. If nothing matches, returns
 * METHOD_NO_ACCEPTABLE. This is a policy helper, not part of the wire format;
 * it is here because every server ends up writing the same loop.
 *
 * @param {number[]} offered methods the client sent
 * @param {number[]} preferred methods the server supports, best first
 * @returns {number}
 */
export function selectMethod(offered, preferred) {
  for (const candidate of preferred) {
    if (offered.includes(candidate)) {
      return candidate;
    }
  }
  return METHOD_NO_ACCEPTABLE;
}
