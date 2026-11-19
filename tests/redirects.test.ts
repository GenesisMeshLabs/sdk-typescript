import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from '@jest/globals';
import { GenesisMeshClient } from '../src/index.js';
import { TEST_KEY } from './helpers.js';

/** Real loopback servers: the redirect handling under test is the runtime's fetch as the SDK calls it. */
const servers: Server[] = [];
async function serve(answer: (req: IncomingMessage) => { status: number; headers?: Record<string, string>; body?: string }) {
  const requests: { method: string; url: string; headers: IncomingMessage['headers']; body: string }[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      requests.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body });
      const { status, headers, body: sent } = answer(req);
      res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
      res.end(sent ?? '');
    });
  });
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, requests };
}
afterEach(async () => {
  await Promise.all(servers.splice(0).map(s => new Promise(resolve => s.close(resolve))));
});

describe('redirects are not followed', () => {
  it.each([301, 302, 303, 307, 308])('a signed admin request answered %s stays with the NA', async status => {
    const other = await serve(() => ({ status: 200, body: '{"attestation_id":"from-the-other-origin","status":"ok"}' }));
    const na = await serve(req => ({ status, headers: { Location: other.url + req.url } }));
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: na.url, signingKeyBase64: TEST_KEY.seedBase64, keyId: 'ops' });

    await expect(gm.attestation.issue({ subject_id: 'x', roles: ['role:client'], validity_hours: 1 }))
      .rejects.toMatchObject({ code: 'unexpected_redirect', status });
    await expect(gm.evidenceStore.status()).rejects.toMatchObject({ code: 'unexpected_redirect', status });

    expect(na.requests.map(r => r.method)).toEqual(['POST', 'GET']);
    expect(na.requests.every(r => typeof r.headers['x-admin-signature'] === 'string')).toBe(true);
    // The other origin never saw the signed requests.
    expect(other.requests).toEqual([]);
  });

  it('names where the redirect pointed, and is not retried', async () => {
    const other = await serve(() => ({ status: 200, body: '{}' }));
    const na = await serve(() => ({ status: 307, headers: { Location: other.url + '/elsewhere' } }));
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: na.url, signingKeyBase64: TEST_KEY.seedBase64, keyId: 'ops', retry: { attempts: 3, baseDelayMs: 1 } });
    await expect(gm.evidenceStore.status()).rejects.toThrow(`redirect to ${other.url}/elsewhere; redirects are not followed`);
    expect(na.requests).toHaveLength(1);
    expect(other.requests).toEqual([]);
  });

  it('the read of the NA key and public reads are not redirected either', async () => {
    const other = await serve(() => ({ status: 200, body: '{"network_authority":{"public_key":"ATTACKER"},"status":"ok"}' }));
    const na = await serve(req => ({ status: 302, headers: { Location: other.url + req.url } }));
    const gm = new GenesisMeshClient({ baseUrl: na.url, signingKeyBase64: TEST_KEY.seedBase64, keyId: 'ops' });
    await expect(gm.evidenceStore.status()).rejects.toMatchObject({ code: 'unexpected_redirect', status: 302 });
    await expect(gm.health.liveness()).rejects.toMatchObject({ code: 'unexpected_redirect', status: 302 });
    expect(na.requests.map(r => r.url)).toEqual(['/sovereign.json', '/healthz']);
    expect(other.requests).toEqual([]);
  });

  it('an endpoint that redirects is reported as reachable and not ready', async () => {
    const other = await serve(() => ({ status: 200, body: '{"status":"ready"}' }));
    const na = await serve(() => ({ status: 302, headers: { Location: other.url + '/readyz' } }));
    const gm = new GenesisMeshClient({ baseUrl: na.url });
    expect(await gm.health.endpoints()).toMatchObject([{ base_url: na.url, reachable: true, ready: false }]);
    expect(other.requests).toEqual([]);
  });

  it('a 300 or a 304 is not a redirect: it is the error of its status', async () => {
    for (const status of [300, 304]) {
      const na = await serve(() => ({ status, body: status === 304 ? '' : '{"error":{"code":"x","message":"y"}}' }));
      const gm = new GenesisMeshClient({ baseUrl: na.url });
      const error = await gm.health.liveness().catch(e => e);
      expect(error).toMatchObject({ status });
      expect(error.code).not.toBe('unexpected_redirect');
    }
  });

  it('an answer that a fetch of the caller followed all the same is refused', async () => {
    const other = await serve(() => ({ status: 200, body: '{"status":"ok"}' }));
    const na = await serve(() => ({ status: 302, headers: { Location: other.url + '/healthz' } }));
    const following: typeof globalThis.fetch = (input, init) => fetch(input, { ...init, redirect: 'follow' });
    const gm = new GenesisMeshClient({ baseUrl: na.url, fetch: following });
    await expect(gm.health.liveness()).rejects.toMatchObject({ code: 'unexpected_redirect' });
  });

  it('an ID starting with a slash is the NA\'s redirect, named as such, not a failed signature', async () => {
    // The NA reads %2F as a slash and answers the doubled slash with 308 to the merged path; followed, the old
    // signature no longer matched the path.
    const na = await serve(req => (req.url?.includes('/%2F')
      ? { status: 308, headers: { Location: req.url.replace('/%2F', '/') } }
      : { status: 401, body: '{"error":{"code":"admin_auth_failed","message":"Invalid admin signature"}}' }));
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: na.url, signingKeyBase64: TEST_KEY.seedBase64, keyId: 'ops' });
    await expect(gm.evidenceStore.vendorHistory('/team-a')).rejects.toMatchObject({ code: 'unexpected_redirect', status: 308 });
    expect(na.requests).toHaveLength(1);
  });
});
