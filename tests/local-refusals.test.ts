import { describe, expect, it } from '@jest/globals';
import {
  canonicalJson, GenesisMeshClient, GenesisMeshError, InvalidArgumentError,
  parseAnchors, publicKeyFromSeed, pythonTimestamp, seedSigner, signBytes, signCanonical, validPublicKey, verifyBytes,
} from '../src/index.js';
import { canonicalJsonUnescaped, jsonUtf8Size } from '../src/auth.js';
import { mockFetch, TEST_KEY } from './helpers.js';

const base = { audience: 'TEST', baseUrl: 'http://na', signingKeyBase64: TEST_KEY.seedBase64, keyId: 'test' };

function client(options: Record<string, unknown> = {}) {
  const fetch = mockFetch({ status: 200, body: {} });
  const gm = new GenesisMeshClient({ ...base, fetch: fetch as unknown as typeof globalThis.fetch, ...options } as never);
  return { gm, fetch };
}

/** What a call rejected with. A refusal thrown before the promise exists would escape a caller's `.catch()`: it fails here. */
async function thrown(call: () => unknown): Promise<unknown> {
  let pending: unknown;
  try {
    pending = call();
  } catch (err) {
    throw new Error(`thrown synchronously, not rejected: ${String(err)}`);
  }
  try {
    await pending;
  } catch (err) {
    return err;
  }
  return null;
}

const urlSafe = (text: string) => text.replace(/\+/g, '-').replace(/\//g, '_');

describe('an argument refused in this process is an InvalidArgumentError', () => {
  it.each<[string, (gm: GenesisMeshClient) => unknown]>([
    ['a page size of 0', gm => gm.evidenceStore.anchors({ limit: 0 })],
    ['an export page size of -1', async gm => { for await (const e of gm.evidenceStore.exportAll(0, -1)) void e; }],
    ['an identifier with a lone surrogate', gm => gm.attestation.get('a\ud800')],
    ['a resource with a lone surrogate', gm => gm.evidenceStore.resourceHead('kv:v/\udc00')],
    ['a grant ID with a lone surrogate', gm => gm.grants.listGrantUses('\ud800')],
    ['a grant read by an ID with a lone surrogate', gm => gm.grants.getGrant('\ud800')],
    ['a grant revoked by an ID with a lone surrogate', gm => gm.grants.revokeGrant('\ud800')],
    ['a policy with a lone surrogate', gm => gm.policy.history('\ud800')],
    ['a review with a lone surrogate', gm => gm.evidenceStore.review('\ud800')],
    ['a review decided by an ID with a lone surrogate', gm => gm.evidenceStore.decideReview('\ud800', { verdict: 'accept' } as never)],
    ['a vendor with a lone surrogate', gm => gm.evidenceStore.vendorHistory('\ud800')],
    ['an observation with a lone surrogate', gm => gm.evidenceStore.judgeObservation('\ud800')],
    ['an attestation revoked by an ID with a lone surrogate', gm => gm.attestation.revoke('\ud800', 'r' as never)],
    ['a grant that ends at no time', gm => gm.grants.issueGrant({ valid_until: new Date('x') } as never)],
    ['a waiver that ends at no time', gm => gm.evidenceStore.decideReview('r', { verdict: 'waive_until', waive_until: new Date('x') })],
    ['a waiver end without the waiver', gm => gm.evidenceStore.decideReview('r', { verdict: 'accept', waive_until: '2027-01-01T00:00:00Z' } as never)],
    ['an evaluation without a basis', gm => gm.boundary.evaluate({ requested_capability: 'read' } as never)],
    ['an evaluation with two bases', gm => gm.boundary.evaluate({ requested_capability: 'read', attestation_id: 'a', agreement: {} } as never)],
    ['evidence that is null', gm => gm.evidenceStore.submit(null as never)],
    ['evidence that is a list', gm => gm.evidenceStore.submit([] as never)],
  ])('%s', async (_name, call) => {
    const { gm, fetch } = client();
    const error = await thrown(() => call(gm));
    expect(error).toBeInstanceOf(InvalidArgumentError);
    expect(error).toBeInstanceOf(GenesisMeshError);
    expect(error).toMatchObject({ code: 'invalid_argument', status: 0, name: 'InvalidArgumentError' });
    expect(fetch).not.toHaveBeenCalled();
  });

  it('a value that holds itself, or nests past the stack, is refused as an argument', () => {
    const circular: Record<string, unknown> = {};
    circular['self'] = circular;
    expect(() => canonicalJson(circular)).toThrow(InvalidArgumentError);
    let deep: unknown = 1;
    for (let i = 0; i < 20_000; i++) deep = [deep];
    expect(() => canonicalJson(deep)).toThrow(InvalidArgumentError);
    // A number that is no number keeps its own refusal.
    expect(() => canonicalJson({ n: NaN })).toThrow(expect.objectContaining({ code: 'non_finite_number' }));
  });

  it('an admin call without a key', async () => {
    const fetch = mockFetch({ status: 200, body: {} });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://na', fetch: fetch as unknown as typeof globalThis.fetch });
    expect(await thrown(() => gm.evidenceStore.status())).toBeInstanceOf(InvalidArgumentError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it('a signer that answers with something other than 64 bytes', async () => {
    for (const answer of [Buffer.alloc(63), null, 'x'.repeat(64), { length: 64 }, new Array(64).fill(0)]) {
      const error = await thrown(() => signCanonical('{}', { keyId: 'k', sign: () => answer as never }));
      expect(error).toBeInstanceOf(InvalidArgumentError);
    }
    await expect(signCanonical('{}', { keyId: 'k', sign: () => new Uint8Array(64) as never })).resolves.toMatchObject({ key_id: 'k' });
  });

  it('a Date that holds no time, wherever a record takes one', () => {
    expect(() => pythonTimestamp(new Date('x'))).toThrow(InvalidArgumentError);
    expect(pythonTimestamp(new Date('2026-01-01T00:00:00.5Z'))).toBe('2026-01-01T00:00:00.500000Z');
  });

  it('sizes and unescaped JSON refuse a value that holds itself too', () => {
    const circular: Record<string, unknown> = {};
    circular['self'] = circular;
    expect(() => jsonUtf8Size(circular)).toThrow(InvalidArgumentError);
    expect(() => canonicalJsonUnescaped(circular)).toThrow(InvalidArgumentError);
  });

  it('anchors that are not anchors', () => {
    expect(() => parseAnchors([{ anchor_sequence: 1 }])).toThrow(InvalidArgumentError);
  });
});

describe('options are checked when the client is built', () => {
  it.each([
    ['no URL', { baseUrl: undefined }],
    ['a URL that is not http', { baseUrl: 'ftp://na' }],
    ['both baseUrl and baseUrls', { baseUrls: ['http://a'] }],
    ['a timeout of 0', { timeout: 0 }],
    ['a negative timeout', { timeout: -1 }],
    ['a timeout that is no number', { timeout: NaN }],
    ['a timeout as text', { timeout: '300' }],
    ['a fractional timeout', { timeout: 1.5 }],
    ['a timeout past what a timer takes', { timeout: 2 ** 31 }],
    ['baseUrls that is not a list', { baseUrl: undefined, baseUrls: 'http://a' }],
    ['headers that are text', { headers: 'abc' }],
    ['headers as a Map', { headers: new Map([['X-Tenant', 'a']]) }],
    ['a header value with a DEL', { headers: { 'X-Tenant': 'a\x7fb' } }],
    ['a header value with a control character', { headers: { 'X-Tenant': 'a\x01b' } }],
    ['a key ID with a line break', { keyId: 'ops\n' }],
    ['a key ID outside Latin-1', { keyId: 'k\u20ac' }],
    ['a signer whose key ID has a line break inside', { signer: { keyId: 'a\nb', sign: () => Buffer.alloc(64) } }],
    ['eleven retries', { retry: { attempts: 11 } }],
    ['a header value with a line break', { headers: { 'X-Tenant': 'a\nb' } }],
    ['a header value with a NUL', { headers: { 'X-Tenant': 'a\0b' } }],
    ['a header value outside Latin-1', { headers: { 'X-Tenant': 'a€b' } }],
    ['a header value that is not text', { headers: { 'X-Tenant': 5 } }],
    ['a header name with a space', { headers: { 'X Tenant': 'a' } }],
    ['an empty header name', { headers: { '': 'a' } }],
    ['a seed of 31 bytes', { signingKeyBase64: Buffer.alloc(31, 1).toString('base64') }],
    ['a seed of 33 bytes', { signingKeyBase64: Buffer.alloc(33, 1).toString('base64') }],
    ['a seed without its padding', { signingKeyBase64: Buffer.alloc(32, 1).toString('base64').replace(/=+$/, '') }],
    ['a seed in the URL-safe alphabet', { signingKeyBase64: urlSafe(Buffer.alloc(32, 0xfb).toString('base64')) }],
    ['a seed with whitespace inside', { signingKeyBase64: Buffer.alloc(32, 1).toString('base64').replace(/^(.{8})/, '$1 ') }],
    ['a seed followed by other characters', { signingKeyBase64: `${Buffer.alloc(32, 1).toString('base64')}!!!!` }],
  ])('%s', (_name, options) => {
    expect(() => client(options)).toThrow(InvalidArgumentError);
  });

  it('takes what HTTP and a timer take', async () => {
    const { gm, fetch } = client({ timeout: 1, headers: { 'X-Tenant': 'café \t1', "x!#$%&'*+.^_`|~9-": '' } });
    await gm.health.health().catch(() => undefined);
    const sent = (fetch.mock.calls[0] as [string, RequestInit])[1].headers as Record<string, string>;
    expect(sent['X-Tenant']).toBe('café \t1');
    expect(() => client({ timeout: 2 ** 31 - 1 })).not.toThrow();
    // What fetch strips around a value (a token read from a file with its line break) is taken.
    expect(() => client({ headers: { Authorization: 'Bearer tok\r\n' } })).not.toThrow();
  });

  it('keeps its own copy of the headers', async () => {
    const headers: Record<string, string> = { 'X-Tenant': 'a' };
    const { gm, fetch } = client({ headers });
    headers['X-Tenant'] = 'b\n';
    await gm.health.health().catch(() => undefined);
    expect(((fetch.mock.calls[0] as [string, RequestInit])[1].headers as Record<string, string>)['X-Tenant']).toBe('a');
  });

  it('a seed signer is refused when it is made, not at the first signature', () => {
    expect(() => seedSigner(Buffer.alloc(31).toString('base64'), 'k')).toThrow(InvalidArgumentError);
    expect(() => signBytes(Buffer.from('m'), 'not base64')).toThrow(InvalidArgumentError);
  });
});

describe('base64 is read as the reference reads it', () => {
  // A key and signature whose base64 holds + or /, so the URL-safe form differs.
  function pair(): { key: string; sig: string; message: Buffer } {
    const message = Buffer.from('message');
    for (let i = 0; i < 500; i++) {
      const seed = Buffer.alloc(32, i).toString('base64');
      const sig = signBytes(message, seed).toString('base64');
      const key = publicKeyFromSeed(seed);
      if (/[+/]/.test(sig) && /[+/]/.test(key)) return { key, sig, message };
    }
    throw new Error('no pair found');
  }

  it('refuses what the reference refuses: the URL-safe alphabet, missing padding, text outside ASCII', () => {
    const { key, sig, message } = pair();
    expect(verifyBytes(message, sig, key)).toBe(true);
    expect(verifyBytes(message, urlSafe(sig), key)).toBe(false);
    expect(verifyBytes(message, sig, urlSafe(key))).toBe(false);
    expect(verifyBytes(message, sig.replace(/=+$/, ''), key)).toBe(false);
    expect(verifyBytes(message, sig, key.replace(/=+$/, ''))).toBe(false);
    expect(verifyBytes(message, `${sig.slice(0, 8)}\u00e9${sig.slice(8)}`, key)).toBe(false);
    expect(verifyBytes(message, 5 as never, key)).toBe(false);
    expect(verifyBytes(message, Buffer.from(sig) as never, key)).toBe(false);
  });

  it('verifies what the reference verifies: characters outside the alphabet are skipped, reading ends at the padding', () => {
    // The NA admits a record whose signature is written so and reports its store as verified.
    const { key, sig, message } = pair();
    for (const written of [`${sig}\n`, `${sig}\r\n`, ` ${sig}`, `${sig.slice(0, 8)}\n${sig.slice(8)}`, `${sig.slice(0, 8)} ${sig.slice(8)}`,
      `${sig}!!!!`, `${sig}=`, `${sig}AAAA`, `=${sig}`, `${sig.slice(0, 8)}\0${sig.slice(8)}`]) {
      expect([written, verifyBytes(message, written, key)]).toEqual([written, true]);
    }
    expect(verifyBytes(message, sig, `${key}\n`)).toBe(true);
    expect(verifyBytes(message, sig, `${key}!!!!`)).toBe(true);
  });

  it('a key of a key history is standard, padded base64 and nothing else, as the reference requires', () => {
    const { key } = pair();
    expect(validPublicKey(key)).toBe(true);
    for (const written of [`${key}\n`, ` ${key}`, urlSafe(key), key.replace(/=+$/, ''), `${key}!!!!`, 5]) {
      expect([written, validPublicKey(written)]).toEqual([written, false]);
    }
  });
});
