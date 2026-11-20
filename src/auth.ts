/**
 * Key operations for Genesis Mesh: canonical JSON, digests, Ed25519 signing
 * and verification, and admin request authentication.
 *
 * The NA verifies admin requests via four HTTP headers:
 *   X-Admin-Key-Id        - which operator key was used
 *   X-Admin-Signature     - Ed25519 over the canonical admin payload (version 2):
 *                           {v, method, path, query, audience, body, key_id, timestamp, nonce}
 *   X-Admin-Timestamp     - ISO 8601 UTC timestamp
 *   X-Admin-Nonce         - UUID v4 replay-protection token
 *
 * Version 2 (Genesis Mesh 1.0.2) binds the signature to the HTTP method, the
 * decoded request path, the query parameters and the target NA's public key,
 * so a captured request cannot be replayed against another route, target,
 * query or Network Authority.
 *
 * Canonical JSON matches Python json.dumps(..., sort_keys=True, separators=(",",":"))
 * applied to the value the NA parses: keys recursively sorted, compact output,
 * non-ASCII escaped (ensure_ascii), and non-integer numbers in Python float repr.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { InvalidArgumentError } from './errors.js';
import { checkStrictJson, StrictJsonError } from './strict-json.js';

/** Escape every non-ASCII UTF-16 unit as \uXXXX, as Python's ensure_ascii does. */
function asciiString(value: string): string {
  return JSON.stringify(value).replace(
    /[^\x00-\x7e]/g,
    ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'),
  );
}

/** Python's `repr()` of a float: the shortest round-trip digits, positional for exponents -4 to 15. */
export function pythonFloatRepr(value: number): string {
  if (Object.is(value, -0)) return '-0.0';
  const [mantissa, expText] = value.toExponential().split('e');
  const exp = Number(expText);
  if (exp >= -4 && exp < 16) {
    const negative = mantissa.startsWith('-');
    const digits = mantissa.replace('-', '').replace('.', '');
    const point = exp + 1;
    let fixed: string;
    if (point <= 0) fixed = '0.' + '0'.repeat(-point) + digits;
    else if (point >= digits.length) fixed = digits + '0'.repeat(point - digits.length) + '.0';
    else fixed = digits.slice(0, point) + '.' + digits.slice(point);
    return (negative ? '-' : '') + fixed;
  }
  const sign = exp < 0 ? '-' : '+';
  return `${mantissa}e${sign}${String(Math.abs(exp)).padStart(2, '0')}`;
}

/**
 * The text Python's json.dumps produces for the value the NA parses from this
 * number's JSON. Integral text stays an int; anything else is a Python float.
 * `pythonFloat` forces float repr for an integral value the NA sent as a float.
 */
function pythonNumber(value: number, pythonFloat = false): string {
  if (!Number.isFinite(value)) throw new StrictJsonError('non_finite_number', 'canonical JSON cannot encode a non-finite number');
  const text = JSON.stringify(value);
  if (!pythonFloat && /^-?\d+$/.test(text)) return text;
  return pythonFloatRepr(value);
}

/**
 * Holder objects/arrays → keys whose value the NA sent as an integral float
 * (`90.0`). JSON.parse yields the number 90; canonical JSON must emit 90.0 or
 * an NA signature over it would not verify.
 */
const PYTHON_FLOATS = new WeakMap<object, Set<string>>();

/**
 * JSON.parse that keeps what Python would sign: integral-valued floats are
 * remembered so canonicalJson reproduces them (`90.0`), and integer literals
 * beyond Number.MAX_SAFE_INTEGER become `bigint` so no digit is lost. Use it
 * for any NA JSON that will be verified or digested. Requires JSON.parse source
 * text access (Node.js 22+).
 *
 * v1.2.0: input every implementation would not read alike (a duplicate key, a
 * lone surrogate, an integer beyond 64 bits, ...) throws `StrictJsonError`.
 */
export function parseJson(text: string): unknown {
  checkStrictJson(text);
  return JSON.parse(text, function (this: object, key: string, value: unknown, context?: { source?: string }) {
    if (typeof value === 'number' && !Number.isSafeInteger(value) && context?.source && /^-?\d+$/.test(context.source)) {
      return BigInt(context.source);
    }
    if (typeof value === 'number' && Number.isInteger(value) && context?.source && /[.eE]/.test(context.source)) {
      let keys = PYTHON_FLOATS.get(this);
      if (!keys) PYTHON_FLOATS.set(this, (keys = new Set()));
      keys.add(key);
    }
    return value;
  });
}

/**
 * Set `key` on a copy without invoking a setter: a received `"__proto__"`
 * key stays a key, as JSON.parse keeps it, rather than setting the prototype.
 */
export function defineMember(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}

/**
 * True when `parseJson` read `holder[key]` from a float literal (`1.0`,
 * `1e0`): a float with an integral value, which is not an integer where one
 * is required, as every implementation reads it (1.3.1).
 */
export function isParsedFloat(holder: object, key: string): boolean {
  return PYTHON_FLOATS.get(holder)?.has(key) ?? false;
}

/**
 * Carry the float spellings `parseJson` recorded for `from` over to a copy
 * holding some of its members (v1.3.0): `1000.0` stays `1000.0` in the
 * copy's canonical JSON.
 */
export function copyPythonFloats(from: object, to: object): void {
  const keys = PYTHON_FLOATS.get(from);
  if (keys) PYTHON_FLOATS.set(to, new Set(keys));
}

/**
 * A deep copy of parsed JSON that keeps what `parseJson` keeps: float
 * spellings, `bigint` integers and `"__proto__"` keys (v1.3.0). `undefined`
 * stays `undefined`.
 */
export function cloneJson<T>(value: T): T {
  if (Array.isArray(value)) {
    const copy = value.map(item => cloneJson(item));
    copyPythonFloats(value, copy);
    return copy as T;
  }
  if (typeof value === 'object' && value !== null) {
    const copy: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) defineMember(copy, key, cloneJson(item));
    copyPythonFloats(value, copy);
    return copy as T;
  }
  return value;
}

function member(holder: object, key: string, value: unknown, ascii: boolean): string {
  if (typeof value === 'number') return pythonNumber(value, PYTHON_FLOATS.get(holder)?.has(key) ?? false);
  return encodeJson(value, ascii);
}

/** Python orders strings by Unicode code point, not UTF-16 code unit. */
export function compareCodePoints(a: string, b: string): number {
  const left = Array.from(a, c => c.codePointAt(0)!);
  const right = Array.from(b, c => c.codePointAt(0)!);
  for (let i = 0; i < Math.min(left.length, right.length); i++) {
    if (left[i] !== right[i]) return left[i] - right[i];
  }
  return left.length - right.length;
}

/** Compact sorted JSON; strings with non-ASCII escaped (`ascii`, the canonical form) or kept as they are. */
function encodeJson(value: unknown, ascii: boolean): string {
  const text = (s: string) => (ascii ? asciiString(s) : JSON.stringify(s));
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'string') return text(value);
  if (typeof value === 'number') return pythonNumber(value);
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (Array.isArray(value)) return '[' + value.map((v, i) => member(value, String(i), v, ascii)).join(',') + ']';
  if (typeof value === 'object') {
    // An object is written by its own enumerable keys, which says what a plain object or a class
    // instance with fields holds. A built-in such as a Date, Map, Set, typed array, boxed string or
    // Error keeps its content elsewhere: written by its keys it would be signed as `{}` (or as a map
    // of indexes). Those are refused; the tag is the same in every realm.
    const tag = Object.prototype.toString.call(value).slice(8, -1);
    if (tag !== 'Object') {
      throw new StrictJsonError('invalid_json',
        `canonical JSON cannot encode a value of type ${tag}: pass plain objects, arrays, strings, numbers and booleans`
        + (tag === 'Date' ? ' (a Date as an ISO 8601 string, such as date.toISOString())' : ''));
    }
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).filter(k => record[k] !== undefined).sort(compareCodePoints);
    return '{' + keys.map(k => `${text(k)}:${member(record, k, record[k], ascii)}`).join(',') + '}';
  }
  throw new StrictJsonError('invalid_json', `canonical JSON cannot encode a ${typeof value}`);
}

/** Compact sorted JSON, byte-identical to the Python canonical form. */
export function canonicalJson(value: unknown): string {
  return encodeWhole(value, true);
}

/** `encodeJson` for a whole value: one that nests past the stack, or holds itself, is refused as an argument. */
function encodeWhole(value: unknown, ascii: boolean): string {
  try {
    return encodeJson(value, ascii);
  } catch (err) {
    if (err instanceof RangeError && /call stack/i.test(err.message)) {
      throw new InvalidArgumentError('the value nests too deeply, or holds itself, to be written as JSON');
    }
    throw err;
  }
}

/**
 * The UTF-8 size of a value's compact JSON with non-ASCII text unescaped, as
 * Pydantic's `model_dump_json` writes it: the size the NA limits execution
 * metadata by (1.3.1). Unlike `JSON.stringify`, it encodes `bigint`.
 */
export function jsonUtf8Size(value: unknown): number {
  return Buffer.byteLength(encodeWhole(value, false), 'utf-8');
}

/**
 * Compact sorted JSON with non-ASCII text kept as it is (`ensure_ascii=False`):
 * the form of every file of an audit pack (v1.5.0), before its final newline.
 */
export function canonicalJsonUnescaped(value: unknown): string {
  return encodeWhole(value, false);
}

/**
 * Nesting a signed record sits under in what carries it: the list of a batch
 * request, or an export entry's quarantine record that holds it.
 */
const RECORD_NESTING = 2;

/**
 * Throw `StrictJsonError` unless a record about to be signed is JSON every
 * implementation reads alike (1.3.1): no lone surrogate, no integer outside
 * 64 bits, no non-finite number, and nesting that leaves room for the request
 * and the export that carry it. Once signed, such a record could only be
 * refused (`invalid_json`); checked first, it never is.
 */
export function checkSignable(record: unknown): void {
  let text: string;
  try {
    text = canonicalJson(record);
  } catch (err) {
    if (err instanceof StrictJsonError) throw err;
    throw new StrictJsonError('invalid_json', (err as Error).message);
  }
  checkStrictJson('['.repeat(RECORD_NESTING) + text + ']'.repeat(RECORD_NESTING));
}

/** SHA-256 hex of a string's UTF-8 bytes. */
export function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf-8').digest('hex');
}

/** SHA-256 hex of a value's canonical JSON - every GM `digest()`. */
export function canonicalDigest(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

/**
 * PKCS8 DER prefix for an Ed25519 private key.
 * Layout: SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING <seed> } }
 * Concatenate with the 32-byte seed to form a valid PKCS8 DER buffer.
 */
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/**
 * SPKI DER prefix for an Ed25519 public key.
 * Layout: SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING { <32-byte key> } }
 */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * The bytes of standard, padded base64, or null for anything else: the
 * URL-safe alphabet, missing padding, whitespace or other characters, which
 * `Buffer.from` reads leniently and the reference implementation refuses.
 */
export function decodeBase64(text: unknown): Buffer | null {
  return typeof text === 'string' && BASE64.test(text) ? Buffer.from(text, 'base64') : null;
}

function seedBytes(seedBase64: string): Buffer {
  const seed = decodeBase64(seedBase64);
  if (seed?.length !== 32) throw new InvalidArgumentError('the Ed25519 seed must be 32 bytes in standard, padded base64');
  return seed;
}

/** Sign raw bytes with an Ed25519 seed (32-byte base64-encoded private key seed). */
export function signBytes(message: Buffer, seedBase64: string): Buffer {
  const seed = seedBytes(seedBase64);
  const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  return cryptoSign(null, message, privateKey);
}

/**
 * The bytes of base64 as the reference reads a signature or a key it verifies
 * with (Python's `base64.b64decode` without `validate`), or null where that
 * raises: characters outside the standard alphabet are skipped (so the
 * URL-safe `-` and `_` are dropped, not read), reading ends at complete
 * padding, and data without its padding is refused. Text outside ASCII is
 * refused. A store the NA holds as verified then verifies here too, and
 * nothing the NA refuses does.
 */
export function decodeBase64Lenient(text: unknown): Buffer | null {
  // Text outside ASCII is refused wherever it stands, past the padding too.
  // eslint-disable-next-line no-control-regex
  if (typeof text !== 'string' || /[^\x00-\x7f]/.test(text)) return null;
  let data = '';
  let pads = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const ch = text[i]!;
    if (ch === '=') {
      const quad = data.length % 4;
      if (quad >= 2 && quad + ++pads >= 4) return Buffer.from(data, 'base64');
      continue;
    }
    if ((code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || (code >= 0x30 && code <= 0x39) || ch === '+' || ch === '/') {
      data += ch;
      pads = 0;
    }
  }
  return data.length % 4 === 0 ? Buffer.from(data, 'base64') : null;
}

/** Verify an Ed25519 signature (base64) with a raw 32-byte public key (base64). */
export function verifyBytes(message: Buffer, signatureBase64: string, publicKeyBase64: string): boolean {
  // Read as the reference reads them, so both verify the same records.
  const raw = decodeBase64Lenient(publicKeyBase64);
  const sig = decodeBase64Lenient(signatureBase64);
  if (raw?.length !== 32 || sig?.length !== 64) return false;
  const publicKey = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
  return cryptoVerify(null, message, publicKey, sig);
}

/** Raw 32-byte public key (base64) for an Ed25519 seed (base64). */
export function publicKeyFromSeed(seedBase64: string): string {
  const seed = seedBytes(seedBase64);
  const privateKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  return spki.subarray(ED25519_SPKI_PREFIX.length).toString('base64');
}

/**
 * An Ed25519 signer. `sign` returns the 64-byte signature; it may be async so
 * the key can live in an HSM or a cloud key service.
 */
export interface Signer {
  readonly keyId: string;
  sign(message: Buffer): Buffer | Promise<Buffer>;
}

/** A Signer backed by a raw Ed25519 seed held in memory. A seed that is not 32 bytes is refused here, not at the first signature. */
export function seedSigner(seedBase64: string, keyId: string): Signer {
  seedBytes(seedBase64);
  return { keyId, sign: (message: Buffer) => signBytes(message, seedBase64) };
}

/** Sign a canonical body with a Signer; returns the GM `{key_id, sig}` pair. */
export async function signCanonical(
  canonical: string,
  signer: Signer,
): Promise<{ key_id: string; sig: string }> {
  const sig = await signer.sign(Buffer.from(canonical, 'utf-8'));
  if (!(sig instanceof Uint8Array) || sig.length !== 64) throw new InvalidArgumentError('signer returned a signature that is not 64 bytes');
  return { key_id: signer.keyId, sig: Buffer.from(sig).toString('base64') };
}

/** True when `sig` verifies the canonical body under any of the public keys. */
export function verifyCanonical(canonical: string, sig: string, publicKeys: readonly string[]): boolean {
  const message = Buffer.from(canonical, 'utf-8');
  return publicKeys.some(key => verifyBytes(message, sig, key));
}

/**
 * A UTC timestamp in the form Pydantic re-serialises unchanged: microsecond
 * precision, `Z` suffix, fraction omitted when zero. `toISOString()` output
 * (`.561Z`) would come back as `.561000Z` and break a signature over it.
 */
export function pythonTimestamp(date: Date = new Date()): string {
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) throw new InvalidArgumentError('a time given as a Date holds no valid time');
  const iso = date.toISOString();
  const ms = date.getUTCMilliseconds();
  const base = iso.slice(0, 19);
  return ms === 0 ? `${base}Z` : `${base}.${String(ms).padStart(3, '0')}000Z`;
}

export interface AdminHeaders extends Record<string, string> {
  'X-Admin-Key-Id': string;
  'X-Admin-Signature': string;
  'X-Admin-Timestamp': string;
  'X-Admin-Nonce': string;
}

/** Admin signature format version (Genesis Mesh 1.0.2). */
export const ADMIN_SIGNATURE_VERSION = 2;

/** What an admin signature binds (signature version 2). */
export interface AdminRequest {
  /** HTTP method, e.g. `POST`. */
  method: string;
  /** The path the NA serves, decoded, without the query string (e.g. `/admin/invite`). */
  path: string;
  /** Query parameters exactly as sent: a name maps to one value or a list in sending order. */
  query?: Readonly<Record<string, string | readonly string[]>>;
  /** The target NA's public key (`network_authority.public_key` in its `/sovereign.json`). */
  audience: string;
  /** JSON body; a request without one signs `{}`. */
  body?: unknown;
}

/** Optional fixed values, for reproducing a signature (tests and conformance vectors). */
export interface AdminSigningOptions {
  timestamp?: string;
  nonce?: string;
}

function normalizeQuery(query: AdminRequest['query']): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [name, value] of Object.entries(query ?? {})) {
    out[name] = Array.isArray(value) ? value.map(String) : [String(value)];
  }
  return out;
}

/** The exact string an operator signs for `request` (canonical JSON, signature version 2). */
export function adminSigningPayload(request: AdminRequest, keyId: string, timestamp: string, nonce: string): string {
  // A decoded path may itself contain '?' (from %3F); query parameters go in `query`.
  if (!request.path.startsWith('/')) {
    throw new InvalidArgumentError('admin request path must start with "/"');
  }
  return canonicalJson({
    v: ADMIN_SIGNATURE_VERSION,
    method: request.method.toUpperCase(),
    path: request.path,
    query: normalizeQuery(request.query),
    audience: request.audience,
    body: request.body ?? {},
    key_id: keyId,
    timestamp,
    nonce,
  });
}

function adminMessage(
  request: AdminRequest,
  keyId: string,
  options: AdminSigningOptions,
): { canonical: string; timestamp: string; nonce: string } {
  const timestamp = options.timestamp ?? new Date().toISOString();
  const nonce = options.nonce ?? randomUUID();
  return { canonical: adminSigningPayload(request, keyId, timestamp, nonce), timestamp, nonce };
}

/** Build the four admin auth headers for one request. */
export function buildAdminHeaders(
  request: AdminRequest,
  keyId: string,
  signingKeyBase64: string,
  options: AdminSigningOptions = {},
): AdminHeaders {
  const { canonical, timestamp, nonce } = adminMessage(request, keyId, options);
  const sig = signBytes(Buffer.from(canonical, 'utf-8'), signingKeyBase64);
  return {
    'X-Admin-Key-Id': keyId,
    'X-Admin-Signature': sig.toString('base64'),
    'X-Admin-Timestamp': timestamp,
    'X-Admin-Nonce': nonce,
  };
}

/** Build the four admin auth headers with a Signer (key id taken from the signer). */
export async function buildAdminHeadersWithSigner(
  request: AdminRequest,
  signer: Signer,
  options: AdminSigningOptions = {},
): Promise<AdminHeaders> {
  const { canonical, timestamp, nonce } = adminMessage(request, signer.keyId, options);
  const { sig } = await signCanonical(canonical, signer);
  return {
    'X-Admin-Key-Id': signer.keyId,
    'X-Admin-Signature': sig,
    'X-Admin-Timestamp': timestamp,
    'X-Admin-Nonce': nonce,
  };
}
