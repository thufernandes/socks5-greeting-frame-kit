/**
 * Public entry point for socks5-greeting-frame-kit.
 *
 * Everything the library exposes is re-exported here so consumers have a
 * single import path. The implementation lives in core.js.
 */

export {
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
} from './core.js';
