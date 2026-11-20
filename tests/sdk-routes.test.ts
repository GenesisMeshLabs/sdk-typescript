import { describe, expect, it } from '@jest/globals';
import { GenesisMeshClient, canonicalJson, verifyBytes, ConflictError, ForbiddenError, ServiceUnavailableError, adminSigningPayload } from '../src/index.js';
import { mockFetch, TEST_KEY } from './helpers.js';
import { vectors } from './vectors.js';

const v = vectors();
interface Route {
  name: string;
  method: string;
  path: string;
  admin: boolean;
  /** Retried, and failed over to another endpoint, on 429/502/503/504 and network errors. */
  idempotent: boolean;
  response?: unknown;
  expected?: unknown;
  body?: unknown;
  call: (gm: GenesisMeshClient) => Promise<unknown>;
}
const intent = { policy_id: 'p', valid_from: v.policy.valid_from, valid_until: v.policy.valid_until };
const routes: Route[] = [
  { name: 'attestation get', method: 'GET', path: '/attestations/a%2Fb', admin: true, idempotent: true, call: gm => gm.attestation.get('a/b') },
  { name: 'attestation status', method: 'GET', path: '/attestations/a%2Fb', admin: false, idempotent: true, call: gm => gm.attestation.getStatus('a/b') },
  { name: 'attestation list', method: 'GET', path: '/attestations?subject_id=Zo%C3%AB&status=active', admin: true, idempotent: true, call: gm => gm.attestation.list({ subject_id: 'Zoë', status: 'active' }) },
  { name: 'attestation verify', method: 'POST', path: '/attestations/verify', admin: false, idempotent: true, body: { attestation: v.attestation }, call: gm => gm.attestation.verify({ attestation: v.attestation }) },
  { name: 'recognition policy', method: 'GET', path: '/recognition-policy', admin: false, idempotent: true, call: gm => gm.attestation.getPolicy() },
  { name: 'revocation feed', method: 'GET', path: '/sovereign-revocation-feed?issuer_sovereign_id=a%2Fb', admin: false, idempotent: true, call: gm => gm.attestation.revocationFeed('a/b') },
  { name: 'evaluate attestation', method: 'POST', path: '/admin/boundary/evaluate', admin: true, idempotent: false, response: { decision: { authorized: true }, justification_proof: {} }, body: { attestation_id: 'a', requested_capability: 'rotate' }, call: gm => gm.boundary.evaluate({ attestation_id: 'a', requested_capability: 'rotate' }) },
  { name: 'policy validate', method: 'POST', path: '/admin/boundary-policies/validate', admin: true, idempotent: false, body: intent, call: gm => gm.policy.validate(intent) },
  { name: 'policy publish', method: 'POST', path: '/admin/boundary-policies', admin: true, idempotent: false, body: intent, call: gm => gm.policy.publish(intent) },
  { name: 'policy list', method: 'GET', path: '/admin/boundary-policies', admin: true, idempotent: true, response: { policies: [v.policy] }, expected: [v.policy], call: gm => gm.policy.list() },
  { name: 'policy active', method: 'GET', path: '/admin/boundary-policies/active', admin: true, idempotent: true, call: gm => gm.policy.active() },
  { name: 'policy history', method: 'GET', path: '/admin/boundary-policies/p%2F1/history', admin: true, idempotent: true, call: gm => gm.policy.history('p/1') },
  { name: 'policy activate/rollback', method: 'POST', path: '/admin/boundary-policies/p%2F1/activate', admin: true, idempotent: false, body: { version: 1 }, call: gm => gm.policy.activate('p/1', 1) },
  { name: 'policy deactivate', method: 'POST', path: '/admin/boundary-policies/p%2F1/deactivate', admin: true, idempotent: false, body: { version: 1 }, call: gm => gm.policy.deactivate('p/1', 1) },
  { name: 'policy verify', method: 'POST', path: '/boundary-policies/verify', admin: false, idempotent: true, body: { policy: v.policy }, call: gm => gm.policy.verify({ policy: v.policy }) },
  { name: 'submit', method: 'POST', path: '/evidence/execution', admin: false, idempotent: true, body: { evidence: v.executions[0] }, call: gm => gm.evidenceStore.submit(v.executions[0]) },
  { name: 'search', method: 'GET', path: '/admin/evidence?vendor_id=a%2Fb&after_sequence=2&limit=10', admin: true, idempotent: true, response: { count: 0, next_after_sequence: null, entries: [] }, call: gm => gm.evidenceStore.search({ vendor_id: 'a/b', after_sequence: 2, limit: 10 }) },
  { name: 'store status', method: 'GET', path: '/admin/evidence/status', admin: true, idempotent: true, call: gm => gm.evidenceStore.status() },
  { name: 'store verify', method: 'GET', path: '/admin/evidence/verify', admin: true, idempotent: true, call: gm => gm.evidenceStore.verify() },
  { name: 'resource history', method: 'GET', path: '/admin/evidence/resources/kv%3Avault/name%20%23', admin: true, idempotent: true, response: { entries: [] }, call: gm => gm.evidenceStore.resourceHistory('kv:vault/name #') },
  { name: 'vendor history', method: 'GET', path: '/admin/evidence/vendors/a%2Fb', admin: true, idempotent: true, response: { entries: [] }, call: gm => gm.evidenceStore.vendorHistory('a/b') },
  { name: 'export text', method: 'GET', path: '/admin/evidence/export?since_sequence=2&limit=10', admin: true, idempotent: true, response: 'lines', call: gm => gm.evidenceStore.exportText({ since_sequence: 2, limit: 10 }) },
  { name: 'executor list', method: 'GET', path: '/admin/evidence/executor-keys', admin: true, idempotent: true, response: { executor_keys: v.executor_keys }, expected: v.executor_keys, call: gm => gm.evidenceStore.listExecutorKeys() },
  { name: 'executor register', method: 'POST', path: '/admin/evidence/executor-keys', admin: true, idempotent: false, body: v.executor_keys[0], call: gm => gm.evidenceStore.registerExecutorKey(v.executor_keys[0]) },
  { name: 'executor retire', method: 'POST', path: '/admin/evidence/executor-keys/a%2Fb/retire', admin: true, idempotent: false, body: {}, call: gm => gm.evidenceStore.retireExecutorKey('a/b') },
  { name: 'retention', method: 'POST', path: '/admin/evidence/retention/apply', admin: true, idempotent: false, body: { older_than_days: 30 }, call: gm => gm.evidenceStore.applyRetention(30) },
  // v1.3.0: changes outside the controlled path.
  { name: 'submit observation', method: 'POST', path: '/evidence/observations', admin: false, idempotent: true, body: { observation: { observation_id: 'o' } }, call: gm => gm.evidenceStore.submitObservation({ observation_id: 'o' } as never) },
  { name: 'submit observations', method: 'POST', path: '/evidence/observations/batch', admin: false, idempotent: true, body: { observations: [{ observation_id: 'o' }] }, response: { results: [{ index: 0, status: 'recorded' }] }, expected: [{ index: 0, status: 'recorded' }], call: gm => gm.evidenceStore.submitObservations([{ observation_id: 'o' } as never]) },
  { name: 'submit break-glass', method: 'POST', path: '/evidence/break-glass', admin: false, idempotent: true, body: { record: { break_glass_id: 'b' } }, call: gm => gm.evidenceStore.submitBreakGlass({ break_glass_id: 'b' } as never) },
  { name: 'judge observation', method: 'POST', path: '/admin/evidence/observations/a%2Fb/judge', admin: true, idempotent: true, body: {}, call: gm => gm.evidenceStore.judgeObservation('a/b') },
  { name: 'judge break-glass', method: 'POST', path: '/admin/evidence/break-glass/a%2Fb/judge', admin: true, idempotent: true, body: {}, call: gm => gm.evidenceStore.judgeBreakGlass('a/b') },
  { name: 'resource changes', method: 'GET', path: '/admin/evidence/changes/kv%3Avault/name%20%23', admin: true, idempotent: true, response: { changes: [] }, call: gm => gm.evidenceStore.resourceChanges('kv:vault/name #') },
  { name: 'operator holders', method: 'GET', path: '/admin/evidence/operator-holders', admin: true, idempotent: true, response: { holders: [{ key_id: 'k' }] }, expected: [{ key_id: 'k' }], call: gm => gm.evidenceStore.operatorHolders() },
  { name: 'propose holder', method: 'POST', path: '/admin/operator-keys/a%2Fb/holder', admin: true, idempotent: false, body: { holder: 'team-b' }, call: gm => gm.evidenceStore.proposeHolder('a/b', 'team-b') },
  { name: 'approve holder', method: 'POST', path: '/admin/operator-keys/holder-changes/p%2F1/approve', admin: true, idempotent: false, body: {}, call: gm => gm.evidenceStore.approveHolder('p/1') },
  // v1.5.0: the key history, anchors, audit packs, archives and retention through a position.
  { name: 'key history', method: 'GET', path: '/na/key-history', admin: false, idempotent: true, call: gm => gm.na.getKeyHistory() },
  { name: 'anchors', method: 'GET', path: '/admin/evidence/anchors?after_anchor=2&limit=10', admin: true, idempotent: true, response: { anchors: [], next_after_anchor: null }, call: gm => gm.evidenceStore.anchors({ after_anchor: 2, limit: 10 }) },
  { name: 'anchor now', method: 'POST', path: '/admin/evidence/anchors', admin: true, idempotent: true, body: {}, call: gm => gm.evidenceStore.anchor() },
  { name: 'audit pack', method: 'POST', path: '/admin/evidence/audit-pack', admin: true, idempotent: false, body: { from_sequence: 5, until: '2026-10-01T00:00:00Z' }, call: gm => gm.evidenceStore.auditPack({ from_sequence: 5, until: '2026-10-01T00:00:00Z' }) },
  { name: 'archives', method: 'GET', path: '/admin/evidence/archives', admin: true, idempotent: true, response: { archives: [] }, call: gm => gm.evidenceStore.archives() },
  { name: 'record archive', method: 'POST', path: '/admin/evidence/archives', admin: true, idempotent: true, body: { manifest: { pack_id: 'p' }, location: 'archive://packs/p' }, call: gm => gm.evidenceStore.recordArchive({ pack_id: 'p' } as never, 'archive://packs/p') },
  { name: 'retention through', method: 'POST', path: '/admin/evidence/retention/apply', admin: true, idempotent: false, body: { through_sequence: 9 }, call: gm => gm.evidenceStore.applyRetention(null, { throughSequence: 9 }) },
  // Verification routes read no NA state: retried and failed over like GETs.
  { name: 'agreement verify', method: 'POST', path: '/agreements/verify', admin: false, idempotent: true, body: { agreement: { agreement_id: 'a' } }, call: gm => gm.agreement.verify({ agreement: { agreement_id: 'a' } } as never) },
  { name: 'boundary verify', method: 'POST', path: '/boundary/verify', admin: false, idempotent: true, body: { decision: { decision_id: 'd' } }, call: gm => gm.boundary.verify({ decision: { decision_id: 'd' } } as never) },
  { name: 'trust evidence verify', method: 'POST', path: '/trust-evidence/verify', admin: false, idempotent: true, body: { evidence: { evidence_id: 'e' } }, call: gm => gm.evidence.verify({ evidence: { evidence_id: 'e' } } as never) },
  { name: 'consensus verify', method: 'POST', path: '/consensus/verify', admin: false, idempotent: true, body: { proof: { proof_id: 'p' } }, call: gm => gm.consensus.verify({ proof: { proof_id: 'p' } } as never) },
  { name: 'disclosure prove', method: 'POST', path: '/disclosure/prove', admin: false, idempotent: true, body: { capability: 'c', capabilities: ['c'], commitment: { commitment_id: 'm' }, prover_sovereign_id: 'B' }, call: gm => gm.disclosure.prove({ capability: 'c', capabilities: ['c'], commitment: { commitment_id: 'm' }, prover_sovereign_id: 'B' } as never) },
  { name: 'disclosure verify', method: 'POST', path: '/disclosure/verify', admin: false, idempotent: true, body: { proof: { proof_id: 'p' }, commitment: { commitment_id: 'm' } }, call: gm => gm.disclosure.verify({ proof: { proof_id: 'p' }, commitment: { commitment_id: 'm' } } as never) },
  { name: 'data usage verify', method: 'POST', path: '/data-usage/verify', admin: false, idempotent: true, body: { intent: { intent_id: 'i' }, policy: { policy_id: 'p' } }, call: gm => gm.dataUsage.verify({ intent: { intent_id: 'i' }, policy: { policy_id: 'p' } } as never) },
  // State-creating admin POSTs are never replayed after they may have reached the NA.
  { name: 'boundary decide', method: 'POST', path: '/admin/boundary/decide', admin: true, idempotent: false, body: { agreement: { agreement_id: 'a' }, requested_capability: 'read' }, call: gm => gm.boundary.decide({ agreement: { agreement_id: 'a' }, requested_capability: 'read' } as never) },
  { name: 'trust evidence build', method: 'POST', path: '/admin/trust-evidence', admin: true, idempotent: false, body: { decision: { verdict: 'allow' } }, call: gm => gm.evidence.build({ decision: { verdict: 'allow' } } as never) },
  { name: 'attestation issue', method: 'POST', path: '/admin/attestations', admin: true, idempotent: false, body: { subject_id: 's', roles: ['role:client'] }, call: gm => gm.attestation.issue({ subject_id: 's', roles: ['role:client'] } as never) },
];

describe.each(routes)('$name', route => {
  it('returns the response and uses the correct URL, body and authentication', async () => {
    const body = route.response ?? { ok: true };
    const fetch = mockFetch({ status: 200, body });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://localhost/', signingKeyBase64: TEST_KEY.seedBase64, keyId: 'test', fetch: fetch as unknown as typeof globalThis.fetch });
    expect(await route.call(gm)).toEqual(route.expected ?? body);
    const [url, init] = fetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('http://localhost' + route.path);
    expect(init.method).toBe(route.method);
    const headers = init.headers as Record<string, string>;
    if (route.admin) {
      expect(headers['X-Admin-Key-Id']).toBe('test');
      const sent = new URL(url);
      const query: Record<string, string[]> = {};
      sent.searchParams.forEach((value, name) => { (query[name] ??= []).push(value); });
      const signed = adminSigningPayload(
        { method: route.method, path: decodeURIComponent(sent.pathname), query, audience: 'TEST', body: route.body ?? {} },
        'test', headers['X-Admin-Timestamp'], headers['X-Admin-Nonce'],
      );
      expect(verifyBytes(Buffer.from(signed), headers['X-Admin-Signature'], TEST_KEY.pubBase64)).toBe(true);
    } else expect(headers['X-Admin-Signature']).toBeUndefined();
    expect(init.body === undefined ? undefined : JSON.parse(String(init.body))).toEqual(route.body);
  });
  it(route.idempotent ? 'is retried after a 503' : 'is not retried after a 503', async () => {
    const body = route.response ?? { ok: true };
    const fetch = mockFetch({ status: 503, body: { error: { code: 'busy', message: 'busy' } } }, { status: 200, body });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://localhost', signingKeyBase64: TEST_KEY.seedBase64, retry: { attempts: 1, baseDelayMs: 0 }, fetch: fetch as unknown as typeof globalThis.fetch });
    if (route.idempotent) expect(await route.call(gm)).toEqual(route.expected ?? body);
    else await expect(route.call(gm)).rejects.toBeInstanceOf(ServiceUnavailableError);
    expect(fetch).toHaveBeenCalledTimes(route.idempotent ? 2 : 1);
  });
  it(route.idempotent ? 'fails over to the next endpoint after a 503' : 'is not replayed on the next endpoint after a 503', async () => {
    const body = route.response ?? { ok: true };
    const fetch = mockFetch({ status: 503, body: { error: { code: 'busy', message: 'busy' } } }, { status: 200, body });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrls: ['http://na-a', 'http://na-b'], signingKeyBase64: TEST_KEY.seedBase64, fetch: fetch as unknown as typeof globalThis.fetch });
    if (route.idempotent) expect(await route.call(gm)).toEqual(route.expected ?? body);
    else await expect(route.call(gm)).rejects.toBeInstanceOf(ServiceUnavailableError);
    const urls = fetch.mock.calls.map(c => new URL(c[0] as string).host);
    expect(urls).toEqual(route.idempotent ? ['na-a', 'na-b'] : ['na-a']);
  });
  it.each([[403, ForbiddenError], [409, ConflictError], [503, ServiceUnavailableError]] as Array<[number, typeof ForbiddenError | typeof ConflictError | typeof ServiceUnavailableError]>)('preserves typed HTTP %s errors and details', async (status, ErrorType) => {
    const fetch = mockFetch({ status, body: { error: { code: 'test_error', message: 'failed', details: { reason: 'test' }, request_id: 'request-1' } } });
    const gm = new GenesisMeshClient({ audience: 'TEST', baseUrl: 'http://localhost', signingKeyBase64: TEST_KEY.seedBase64, fetch: fetch as unknown as typeof globalThis.fetch });
    const pending = route.call(gm);
    await expect(pending).rejects.toBeInstanceOf(ErrorType);
    await expect(pending).rejects.toMatchObject({ code: 'test_error', details: { reason: 'test' }, requestId: 'request-1' });
  });
});

describe('attestation list without a signing key', () => {
  it('asks unsigned and gets the count (1.0.2)', async () => {
    const fetch = mockFetch({ status: 200, body: { count: 3 } });
    const gm = new GenesisMeshClient({ baseUrl: 'http://localhost/', fetch: fetch as unknown as typeof globalThis.fetch });
    expect(await gm.attestation.list({ status: 'active' })).toEqual({ count: 3 });
    const [url, init] = fetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('http://localhost/attestations?status=active');
    expect((init.headers as Record<string, string>)['X-Admin-Signature']).toBeUndefined();
  });
});

describe('attestation reads without a signing key', () => {
  it('getStatus and get ask unsigned (1.10.0)', async () => {
    const body = { attestation_id: 'a', status: 'revoked', revoked_at: '2026-11-09T00:00:00Z', revocation_reason: 'ended',
      reissued_from: null, superseded_by: null };
    const fetch = mockFetch({ status: 200, body });
    const gm = new GenesisMeshClient({ baseUrl: 'http://localhost/', fetch: fetch as unknown as typeof globalThis.fetch });
    expect(await gm.attestation.getStatus('a')).toEqual(body);
    await gm.attestation.get('a');
    for (const [url, init] of fetch.mock.calls as [string, RequestInit][]) {
      expect(url).toBe('http://localhost/attestations/a');
      expect((init.headers as Record<string, string>)['X-Admin-Signature']).toBeUndefined();
    }
  });
});
