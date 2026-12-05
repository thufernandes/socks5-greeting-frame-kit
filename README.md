# socks5-greeting-frame-kit

Encode and decode the SOCKS5 method-selection handshake bytes for client and
server implementations.

```js
import {
  encodeGreeting,
  decodeGreeting,
  encodeMethodSelection,
  decodeMethodSelection,
  selectMethod,
  METHOD_NO_AUTH,
  METHOD_USERNAME_PASSWORD,
  METHOD_NO_ACCEPTABLE,
} from 'socks5-greeting-frame-kit';

// Client side: build the greeting and hand it to the socket.
const greeting = encodeGreeting([METHOD_NO_AUTH, METHOD_USERNAME_PASSWORD]);
// Uint8Array(4) [ 5, 2, 0, 2 ]

// Server side: parse what arrived.
const { methods } = decodeGreeting(greeting);
// [ 0, 2 ]

// Server side: choose one and reply.
const method = selectMethod(methods, [METHOD_USERNAME_PASSWORD, METHOD_NO_AUTH]);
const reply = encodeMethodSelection(method);
// Uint8Array(2) [ 5, 2 ]

// Client side: parse the reply.
const { method: chosen } = decodeMethodSelection(reply);
// 2
```

## Why this exists

Every SOCKS5 implementation starts with the same four bytes and every one of
them gets a different corner wrong: forgetting that `NMETHODS` is a count and
not a length, accepting a zero-method greeting, or silently truncating when the
buffer is short. The wire format is small enough to live in one file and
boring enough that it deserves to be tested once instead of re-derived in every
client and server.

The trade-off is that this library does not own a socket or a stream. It takes
and returns `Uint8Array` values, so the caller decides when to read, how much to
buffer, and what to do about partial reads. That keeps the framing rules
isolated and testable without a network, at the cost of the caller having to
feed complete messages.

## The awkward edge

`decodeGreeting` treats the `NMETHODS` byte as authoritative. Bytes after the
declared methods are ignored, which means you can hand it a buffer that
contains the greeting plus whatever else arrived in the same read. Bytes
*before* the declared methods are complete are an error, so a partial read must
be buffered by the caller until the full greeting is present.

The server's `METHOD_NO_ACCEPTABLE` (`0xff`) is a valid method value only in a
method-selection reply. `encodeGreeting` will happily put it in a client
greeting if you ask it to, because the protocol does not forbid it; whether a
server treats it as meaningful is the server's policy.

## Performance

The window keeps a bounded buffer, so `push` is constant time and memory does not
grow with the length of the stream. `peak` and `trough` are linear in the window
size, which is the trade that keeps `push` cheap.

