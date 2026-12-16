export const TextEncoder = globalThis.TextEncoder;
export const TextDecoder = globalThis.TextDecoder;
export const join = (...parts) => parts.filter(Boolean).join('/');
export const readFileSync = () => {
  throw new Error('WASM_FS_UNSUPPORTED_IN_BROWSER');
};
export default {
  TextEncoder,
  TextDecoder,
  join,
  readFileSync,
};