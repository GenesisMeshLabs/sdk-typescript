import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { GenesisMeshClient, HttpTransport, SecretMaterialError, parseJson, canonicalJson, seedSigner, signBytes } from '../src/index.js';
import { buildTransport, mockFetch, TEST_KEY } from './helpers.js';
import { vectors } from './vectors.js';

describe('transport extensions', () => {
  it.each([429, 502, 503, 504])('retries GET after %s with a fresh admin nonce', async status => {
    const fetch = mockFetch({ status, body: {} }, { status: 200, body: { ok: true } });
    const http = buildTransport(fetch, { retry: { attempts: 1, baseDelayMs: 0 } });
    expect(await http.adminGet('/admin/test')).toEqual({ ok: true });
    expect(fetch).toHaveBeenCalledTimes(2);
    const headers = fetch.mock.calls.map(call => (call[1] as RequestInit).headers as Record<string, string>);
    expect(headers[0]['X-Admin-Nonce']).not.toBe(headers[1]['X-Admin-Nonce']);
  });
  describe('Retry-After in retries', () => {
    /** A fetch whose refusals carry Retry-After, recording when each request was made on the fake clock. */
    const throttled = (retryAfter: string, refusals: number, status = 429) => {
      const at: number[] = [];
      const fetch = jest.fn(async () => {
        at.push(Date.now());
        const refused = at.length <= refusals;
        return {
          ok: !refused, status: refused ? status : 200,
          headers: { get: (name: string) => (refused && name.toLowerCase() === 'retry-after' ? retryAfter : null) },
          text: async () => JSON.stringify(refused ? { error: { code: 'rate_limit_exceeded', message: 'Rate limit exceeded' } } : { ok: true }),
        } as unknown as Response;
      });
      return { fetch, at };
    };
    const run = async <T>(call: Promise<T>): Promise<T | Error> => {
      const settled = call.catch((err: Error) => err);
      await jest.runAllTimersAsync();
      return settled;
    };
    beforeEach(() => { jest.useFakeTimers({ now: Date.parse('2026-01-01T00:00:00Z') }); });
    afterEach(() => { jest.useRealTimers(); });

    it.each([429, 503])('waits for the Retry-After of a %s before the retry', async status => {
      const { fetch, at } = throttled('3', 2, status);
      const http = buildTransport(fetch, { retry: { attempts: 3, baseDelayMs: 100 } });
      expect(await run(http.publicGet('/health'))).toEqual({ ok: true });
      expect(at.map(t => t - at[0])).toEqual([0, 3000, 6000]);
    });
    it('waits for the backoff when it is longer than Retry-After', async () => {
      const { fetch, at } = throttled('1', 2);
      const http = buildTransport(fetch, { retry: { attempts: 2, baseDelayMs: 4000 } });
      expect(await run(http.publicGet('/health'))).toEqual({ ok: true });
      expect(at.map(t => t - at[0])).toEqual([0, 4000, 12000]);
    });
    it('reads a Retry-After given as a date', async () => {
      const { fetch, at } = throttled('Thu, 01 Jan 2026 00:00:05 GMT', 1);
      const http = buildTransport(fetch, { retry: { attempts: 1, baseDelayMs: 0 } });
      expect(await run(http.publicGet('/health'))).toEqual({ ok: true });
      expect(at[1] - at[0]).toBe(5000);
    });
    it('waits for exactly the cap, 60 seconds', async () => {
      const { fetch, at } = throttled('60', 1);
      const http = buildTransport(fetch, { retry: { attempts: 1, baseDelayMs: 0 } });
      expect(await run(http.publicGet('/health'))).toEqual({ ok: true });
      expect(at[1] - at[0]).toBe(60_000);
    });
    it('does not retry when the NA asks for longer than 60 seconds, and reports the wait', async () => {
      const { fetch } = throttled('61', 5);
      const http = buildTransport(fetch, { retry: { attempts: 3, baseDelayMs: 0 } });
      const err = await run(http.publicGet('/health'));
      expect(err).toMatchObject({ code: 'rate_limit_exceeded', status: 429, retryAfterSeconds: 61 });
      expect(fetch).toHaveBeenCalledTimes(1);
    });
    /** Endpoints by base URL: each answers its scripted statuses in turn (the last one repeats), with its Retry-After on refusals. */
    const endpoints = (script: Record<string, { statuses: number[]; retryAfter?: string }>) => {
      const calls: { url: string; at: number }[] = [];
      const served: Record<string, number> = {};
      const fetch = jest.fn(async (input: string | URL | Request) => {
        const url = String(input);
        calls.push({ url, at: Date.now() });
        const base = Object.keys(script).find(b => url.startsWith(b)) as string;
        const { statuses, retryAfter } = script[base];
        const status = statuses[Math.min(served[base] ?? 0, statuses.length - 1)];
        served[base] = (served[base] ?? 0) + 1;
        const ok = status === 200;
        const body = !ok ? { error: { code: 'x', message: 'refused' } }
          : url.endsWith('/sovereign.json') ? { network_authority: { public_key: 'NA-KEY' } } : { ok: true };
        return {
          ok, status, text: async () => JSON.stringify(body),
          headers: { get: (name: string) => (!ok && retryAfter !== undefined && name.toLowerCase() === 'retry-after' ? retryAfter : null) },
        } as unknown as Response;
      });
      return { fetch, calls };
    };
    it('waits for the Retry-After of the NA key lookup behind an admin request', async () => {
      const { fetch, calls } = endpoints({ 'http://a': { statuses: [429, 429, 200], retryAfter: '2' } });
      const http = buildTransport(fetch, { baseUrl: 'http://a', audience: undefined, retry: { attempts: 3, baseDelayMs: 100 } });
      expect(await run(http.adminGet('/admin/test'))).toEqual({ ok: true });
      expect(calls.map(c => [c.url, c.at - calls[0].at])).toEqual([
        ['http://a/sovereign.json', 0], ['http://a/sovereign.json', 2000], ['http://a/sovereign.json', 4000], ['http://a/admin/test', 4000],
      ]);
    });
    it('does not retry a key lookup asked to wait longer than 60 seconds, and reports the wait', async () => {
      const { fetch, calls } = endpoints({ 'http://a': { statuses: [429], retryAfter: '61' } });
      const http = buildTransport(fetch, { baseUrl: 'http://a', audience: undefined, retry: { attempts: 3, baseDelayMs: 100 } });
      expect(await run(http.adminGet('/admin/test'))).toMatchObject({ code: 'na_public_key_unavailable', status: 429, retryAfterSeconds: 61 });
      expect(calls).toHaveLength(1);
    });
    it('with several endpoints, waits for what the endpoint it returns to asked', async () => {
      // A asked for 3 seconds, B for nothing: the retry goes back to A, after A's wait.
      const first = endpoints({ 'http://a': { statuses: [503, 200], retryAfter: '3' }, 'http://b': { statuses: [503] } });
      const http = new HttpTransport({ audience: 'TEST', baseUrls: ['http://a', 'http://b'], fetch: first.fetch as unknown as typeof globalThis.fetch, retry: { attempts: 1, baseDelayMs: 100 } });
      expect(await run(http.publicGet('/health'))).toEqual({ ok: true });
      expect(first.calls.map(c => [c.url, c.at - first.calls[0].at])).toEqual([['http://a/health', 0], ['http://b/health', 0], ['http://a/health', 3000]]);
      // A asked for nothing, B for longer than the cap: A is still retried, after the backoff.
      const second = endpoints({ 'http://a': { statuses: [503, 200] }, 'http://b': { statuses: [503], retryAfter: '61' } });
      const other = new HttpTransport({ audience: 'TEST', baseUrls: ['http://a', 'http://b'], fetch: second.fetch as unknown as typeof globalThis.fetch, retry: { attempts: 1, baseDelayMs: 100 } });
      expect(await run(other.publicGet('/health'))).toEqual({ ok: true });
      expect(second.calls.map(c => [c.url, c.at - second.calls[0].at])).toEqual([['http://a/health', 0], ['http://b/health', 0], ['http://a/health', 100]]);
    });
    it.each([502, 504])('waits for the Retry-After of a %s too', async status => {
      const { fetch, at } = throttled('2', 1, status);
      const http = buildTransport(fetch, { retry: { attempts: 1, baseDelayMs: 0 } });
      expect(await run(http.publicGet('/health'))).toEqual({ ok: true });
      expect(at[1] - at[0]).toBe(2000);
    });
    it('keeps the backoff when Retry-After is absent or unreadable', async () => {
      for (const header of ['', 'soon']) {
        const { fetch, at } = throttled(header, 1);
        const http = buildTransport(fetch, { retry: { attempts: 1, baseDelayMs: 250 } });
        expect(await run(http.publicGet('/health'))).toEqual({ ok: true });
        expect(at[1] - at[0]).toBe(250);
      }
    });
  });
  it('retries network failures but stops at the configured bound', async () => {
    const fetch = jest.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('offline'));
    await expect(buildTransport(fetch, { retry: { attempts: 2, baseDelayMs: 0 } }).publicGet('/test')).rejects.toThrow('offline');
    expect(fetch).toHaveBeenCalledTimes(3);
  });
  it('does not retry by default or for state-creating POSTs', async () => {
    for (const options of [{}, { retry: { attempts: 2, baseDelayMs: 0 } }]) {
      const fetch = mockFetch({ status: 503, body: {} });
      await expect(buildTransport(fetch, options).adminPost('/admin/attestations', {})).rejects.toThrow();
      expect(fetch).toHaveBeenCalledTimes(1);
    }
    const fetch = mockFetch({ status: 503, body: {} });
    await expect(buildTransport(fetch).publicGet('/test')).rejects.toThrow();
    expect(fetch).toHaveBeenCalledTimes(1);
  });
  it.each([400, 401, 403, 409, 422])('does not retry HTTP %s', async status => {
    const fetch = mockFetch({ status, body: {} });
    await expect(buildTransport(fetch, { retry: { attempts: 2, baseDelayMs: 0 } }).publicGet('/test')).rejects.toThrow();
    expect(fetch).toHaveBeenCalledTimes(1);
  });
  it('retries explicitly idempotent verification and evidence POSTs', async () => {
    const fetch = mockFetch({ status: 503, body: {} }, { status: 200, body: { status: 'duplicate' } });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://local', retry: { attempts: 1, baseDelayMs: 0 }, fetch: fetch as unknown as typeof globalThis.fetch });
    expect(await gm.evidenceStore.submit(vectors().executions[0])).toEqual({ status: 'duplicate' });
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it('uses async signers in preference to seeds, without caching or fallback', async () => {
    const fetch = mockFetch({ status: 200, body: {} });
    const sign = jest.fn(async (bytes: Buffer) => signBytes(bytes, TEST_KEY.seedBase64));
    const http = buildTransport(fetch, { signingKeyBase64: 'invalid', signer: { keyId: 'HSM', sign } });
    await http.adminGet('/a'); await http.adminGet('/b');
    expect(http.keyId).toBe('HSM'); expect(sign).toHaveBeenCalledTimes(2);
    sign.mockRejectedValue(new Error('signing unavailable'));
    await expect(http.adminGet('/c')).rejects.toThrow('signing unavailable');
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it('preserves integral Python floats in response parsing and outgoing bodies', async () => {
    const fetch = mockFetch({ status: 200, body: '{"condition":{"max":90.0}}' });
    const http = buildTransport(fetch);
    const parsed = await http.publicGet('/test');
    expect(canonicalJson(parsed)).toBe('{"condition":{"max":90.0}}');
    await http.adminPost('/test', parsed);
    expect((fetch.mock.calls[1][1] as RequestInit).body).toBe('{"condition":{"max":90.0}}');
  });
  it('handles raw NDJSON and malformed responses', async () => {
    const fetch = mockFetch({ status: 200, body: 'line\n' }, { status: 200, body: 'bad' }, { status: 503, body: 'bad' });
    const http = buildTransport(fetch);
    expect(await http.adminGetText('/export')).toBe('line\n');
    await expect(http.publicGet('/bad')).rejects.toMatchObject({ name: 'NetworkError' });
    await expect(http.adminGetText('/bad')).rejects.toMatchObject({ status: 503 });
  });
  it.each([Infinity, -1, 1.5, 11])('rejects invalid retry attempts %s', attempts => {
    expect(() => new HttpTransport({ audience: 'TEST', baseUrl: 'http://local', retry: { attempts } })).toThrow('retry');
  });
  it('rejects invalid retry delay', () => {
    expect(() => new HttpTransport({ audience: 'TEST', baseUrl: 'http://local', retry: { attempts: 1, baseDelayMs: Infinity } })).toThrow('retry');
  });
  it('keeps seed signers usable directly', async () => {
    expect((await seedSigner(TEST_KEY.seedBase64, 'key').sign(Buffer.from('message'))).length).toBe(64);
    expect(parseJson('{"x":1}')).toEqual({ x: 1 });
  });
});

describe('preflight guards', () => {
  it('leaves the size of an evaluation context to the NA, which allows 64 KB', async () => {
    const fetch = mockFetch({ status: 200, body: { decision: {}, justification_proof: {} } });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://local', signingKeyBase64: TEST_KEY.seedBase64, keyId: 'key', fetch: fetch as unknown as typeof globalThis.fetch });
    // 24 KB and 60 KB: over the 16 KB limit of evidence metadata, within the NA's limit for a context.
    for (const words of [6_000, 15_000]) {
      const context = { request_parameters: { notes: 'a b '.repeat(words) }, attributes: { owner: 'team-a' } };
      await gm.boundary.evaluate({ attestation_id: 'a', requested_capability: 'rotate', context });
      const sent = JSON.parse((fetch.mock.calls.at(-1)![1] as RequestInit).body as string);
      expect(sent.context).toEqual(context);
    }
    expect(fetch).toHaveBeenCalledTimes(2);
    // The NA's refusal of a larger one reaches the caller with its code and details.
    const refusing = mockFetch({ status: 400, body: { error: { code: 'invalid_context', message: 'too large', details: { max_bytes: 65536 } } } });
    const other = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://local', signingKeyBase64: TEST_KEY.seedBase64, keyId: 'key', fetch: refusing as unknown as typeof globalThis.fetch });
    await expect(other.boundary.evaluate({ attestation_id: 'a', requested_capability: 'rotate', context: { attributes: { notes: 'a b '.repeat(20_000) } } }))
      .rejects.toMatchObject({ code: 'invalid_context', status: 400, details: { max_bytes: 65536 } });
  });
  it('blocks context secrets before signing or sending evaluation', async () => {
    const fetch = mockFetch({ status: 200, body: {} });
    const sign = jest.fn(async () => Buffer.alloc(64));
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://local', signer: { keyId: 'key', sign }, fetch: fetch as unknown as typeof globalThis.fetch });
    await expect(gm.boundary.evaluate({ attestation_id: 'a', requested_capability: 'rotate', context: { attributes: { nested: { client_secret: 'no' } } } })).rejects.toBeInstanceOf(SecretMaterialError);
    expect(fetch).not.toHaveBeenCalled(); expect(sign).not.toHaveBeenCalled();
  });
  it('blocks direct evidence submission containing secret material', async () => {
    const fetch = mockFetch({ status: 200, body: {} });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://local', fetch: fetch as unknown as typeof globalThis.fetch });
    await expect(gm.evidenceStore.submit({ ...vectors().executions[0], execution_parameters: { secret: 'no' } })).rejects.toBeInstanceOf(SecretMaterialError);
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe('response-body network failures', () => {
  it('retries a dropped response body for idempotent requests', async () => {
    const fetch = jest.fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce({ ok: true, status: 200, text: async () => { throw new Error('connection reset'); } } as unknown as Response)
      .mockResolvedValueOnce(new Response('{"ok":true}'));
    expect(await buildTransport(fetch, { retry: { attempts: 1, baseDelayMs: 0 } }).publicGet('/test')).toEqual({ ok: true });
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it('does not retry a state-creating request after a dropped response body', async () => {
    const fetch = jest.fn<typeof globalThis.fetch>().mockResolvedValue({ ok: true, status: 201, text: async () => { throw new Error('connection reset'); } } as unknown as Response);
    await expect(buildTransport(fetch, { retry: { attempts: 1, baseDelayMs: 0 } }).adminPost('/admin/attestations', {})).rejects.toMatchObject({ name: 'NetworkError' });
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe('boundary evaluation basis', () => {
  it('sends an agreement basis without an attestation ID', async () => {
    const fetch = mockFetch({ status: 200, body: vectors().allowed });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://local', signingKeyBase64: TEST_KEY.seedBase64, fetch: fetch as unknown as typeof globalThis.fetch });
    const agreement = { agreement_id: 'agreement', offerer_sovereign_id: 'a', responder_sovereign_id: 'b',
      agreed_terms: { capabilities: ['read'], scope: {}, valid_from: '2026-01-01T00:00:00Z', valid_until: '2027-01-01T00:00:00Z', freshness_commitment: 0 },
      offer_id: 'offer', offerer_evidence: {}, responder_evidence: {}, graph_digest: 'digest',
      established_at: '2026-01-01T00:00:00Z', expires_at: '2027-01-01T00:00:00Z', signatures: [] };
    expect(await gm.boundary.evaluate({ agreement, requested_capability: 'read' })).toHaveProperty('decision');
    const body = JSON.parse(String((fetch.mock.calls[0][1] as RequestInit).body));
    expect(body.agreement).toEqual(agreement); expect(body.attestation_id).toBeUndefined();
  });
  it('rejects missing or ambiguous bases before HTTP', async () => {
    const fetch = mockFetch({ status: 200, body: {} });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://local', fetch: fetch as unknown as typeof globalThis.fetch });
    for (const params of [{ requested_capability: 'read' }, { requested_capability: 'read', attestation_id: 'a', agreement: {} }]) {
      await expect(gm.boundary.evaluate(params as unknown as import('../src/boundary.js').EvaluateParams)).rejects.toThrow('exactly one');
    }
    expect(fetch).not.toHaveBeenCalled();
  });
});
