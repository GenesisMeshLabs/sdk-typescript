import { describe, expect, it } from '@jest/globals';
import { GenesisMeshClient, NetworkError } from '../src/index.js';
import { mockFetch, TEST_KEY } from './helpers.js';

/** A client whose NA answers every request with one status and body. */
function answering(status: number, body: unknown) {
  const fetch = mockFetch({ status, body });
  const gm = new GenesisMeshClient({
    audience: 'TEST', baseUrl: 'http://local', signingKeyBase64: TEST_KEY.seedBase64, keyId: 'ops',
    fetch: fetch as unknown as typeof globalThis.fetch,
  });
  return { gm, fetch };
}

const unread = { code: 'response_body_unreadable' };

describe('a success that is not what the route returns', () => {
  // What something answering in the NA's place gives: a proxy, a gateway, a captive portal.
  const calls: [string, (gm: GenesisMeshClient) => Promise<unknown>][] = [
    ['health.health', gm => gm.health.health()],
    ['evidenceStore.status', gm => gm.evidenceStore.status()],
    ['policy.list', gm => gm.policy.list()],
    ['evidenceStore.listExecutorKeys', gm => gm.evidenceStore.listExecutorKeys()],
    ['evidenceStore.operatorHolders', gm => gm.evidenceStore.operatorHolders()],
    ['evidenceStore.resourceHead', gm => gm.evidenceStore.resourceHead('kv:v/s')],
    ['attestation.issue', gm => gm.attestation.issue({ subject_id: 'x', roles: ['role:client'], validity_hours: 1 })],
    ['grants.allGrants', async gm => { for await (const grant of gm.grants.allGrants()) void grant; }],
  ];

  it.each([
    ['null', 'null', 'the answer is null, not an object'],
    ['a list', '[]', 'the answer is a list, not an object'],
    ['a string', '"ok"', 'the answer is a string, not an object'],
    ['a number', '5', 'the answer is a number, not an object'],
    ['the NA\'s error under a success status', '{"error":{"code":"attestation_not_found","message":"x"}}',
      'a success status carries the error attestation_not_found'],
  ])('%s is an unreadable answer for every call, never a result', async (_name, body, says) => {
    for (const [name, call] of calls) {
      const { gm } = answering(200, body);
      const error = await call(gm).then(() => null, e => e);
      expect([name, error instanceof NetworkError, error?.code]).toEqual([name, true, 'response_body_unreadable']);
      expect(error.message).toContain(`HTTP 200: ${says}`);
    }
  });

  it('an object without the list a route answers is not an empty list', async () => {
    for (const [name, call] of calls.filter(([n]) => /list|Holders|allGrants/.test(n))) {
      const error = await call(answering(200, {}).gm).then(() => null, e => e);
      expect([name, error?.code]).toEqual([name, 'response_body_unreadable']);
      expect(error.message).toContain('the answer has no list of');
    }
    // The list as another kind is not a list either.
    await expect(answering(200, { policies: 'none' }).gm.policy.list()).rejects.toMatchObject(unread);
    await expect(answering(200, { policies: [] }).gm.policy.list()).resolves.toEqual([]);
  });

  it('a resource head without a position or a digest is not a head', async () => {
    for (const body of [{}, { resource_id: 'kv:v/s' }, { resource_sequence: 0, record_digest: 'ab' },
      { resource_sequence: 2, record_digest: '' }, { resource_sequence: '2', record_digest: 'ab' }]) {
      await expect(answering(200, body).gm.evidenceStore.resourceHead('kv:v/s')).rejects.toMatchObject(unread);
    }
    await expect(answering(200, { resource_id: 'kv:v/s', resource_sequence: 2, record_digest: 'ab' }).gm.evidenceStore.resourceHead('kv:v/s'))
      .resolves.toEqual({ resource_sequence: 2, record_digest: 'ab' });
  });

  it('a time token answer without a token is not a token', async () => {
    const request = { grant_id: 'g', requested_at: '2026-01-01T00:00:00Z', signature: { key_id: 'k', sig: 's' } };
    await expect(answering(200, {}).gm.grants.requestTimeToken(request as never)).rejects.toMatchObject(unread);
  });

  it('an answer that has a field named error is still a result', async () => {
    const { gm } = answering(200, { status: 'healthy', network: 'n', error: 'none' });
    await expect(gm.health.health()).resolves.toMatchObject({ status: 'healthy' });
  });
});

describe('readiness', () => {
  const checks = {
    ha_mode: 'off', rate_limiter: 'memory',
    database: { backend: 'sqlite', writable: true, schema_version: 20, expected_schema_version: 20 },
    signing_key: { key_id: 'na', provider: 'file', fingerprint: 'ab'.repeat(32) },
  };

  it('is ready only on the NA\'s own answer', async () => {
    await expect(answering(200, { status: 'ready', ...checks }).gm.health.readiness()).resolves.toMatchObject({ ready: true, status: 'ready' });
    // A 200 from something else is not the NA saying it is ready.
    for (const body of [{}, { status: 'ready' }, { status: 'ready', database: checks.database }, { welcome: true }]) {
      await expect(answering(200, body).gm.health.readiness()).rejects.toMatchObject(unread);
    }
  });

  it('reports an endpoint that answers 200 without the checks as not ready', async () => {
    const [endpoint] = await answering(200, { welcome: true }).gm.health.endpoints();
    expect(endpoint).toMatchObject({ ready: false });
    const [ready] = await answering(200, { status: 'ready', ...checks }).gm.health.endpoints();
    expect(ready).toMatchObject({ reachable: true, ready: true });
  });

  it('signs the read when asked, which a 1.11.2 NA needs before it names its instance', async () => {
    const probe = answering(200, { status: 'ready', ...checks });
    await probe.gm.health.readiness();
    const unsigned = (probe.fetch.mock.calls[0] as [string, RequestInit])[1].headers as Record<string, string>;
    expect(unsigned['X-Admin-Signature']).toBeUndefined();

    const signed = answering(200, { status: 'ready', ...checks, instance: 'host:1', db_path: '/var/na.db' });
    const named = await signed.gm.health.readiness({ signed: true });
    expect(named).toMatchObject({ ready: true, instance: 'host:1', db_path: '/var/na.db' });
    const [url, init] = signed.fetch.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(url).toBe('http://local/readyz');
    expect([typeof headers['X-Admin-Signature'], headers['X-Admin-Key-Id']]).toEqual(['string', 'ops']);
  });

  it('a signed read of a not-ready NA is still an answer, not an error', async () => {
    const { gm } = answering(503, { error: { code: 'service_not_ready', message: 'x', details: { ...checks, database: { ...checks.database, writable: false } } } });
    await expect(gm.health.readiness({ signed: true })).resolves.toMatchObject({ ready: false, status: 'not_ready', database: { writable: false } });
  });
});
