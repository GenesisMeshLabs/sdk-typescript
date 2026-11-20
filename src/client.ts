/**
 * HTTP transport layer for the Genesis Mesh SDK.
 * Handles request dispatch, response parsing, error mapping and opt-in retries.
 * Admin-route authentication is delegated to auth.ts.
 */

import { buildAdminHeadersWithSigner, canonicalJson, parseJson, seedSigner, type Signer } from './auth.js';
import { fromHttpError, GenesisMeshError, NetworkError, retryAfterSeconds, InvalidArgumentError } from './errors.js';
import type { EvidenceOutbox, RecordOutbox } from './outbox.js';
import { decodeUtf8, StrictJsonError } from './strict-json.js';

/** JSON refused for its form (a duplicate key, ...): the reason is kept; a body that is not JSON stays a NetworkError. */
const refusedForm = (err: unknown): boolean => err instanceof StrictJsonError && err.reason !== 'invalid_json';

/** The longest wait before a retry: the backoff's cap, and the longest Retry-After a retry waits for. */
const MAX_RETRY_DELAY_MS = 60_000;

/** The statuses `fetch` follows to the `Location` they name. */
const REDIRECTS: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/**
 * Throws `unexpected_redirect` for a redirect (in a browser, an opaque redirect, with status 0 and no location).
 * A redirect followed would send the request, with its admin signature and on a 307 or 308 its body, on to
 * whatever origin the answer names. A response a caller's own `fetch` followed all the same is refused too.
 */
function refuseRedirect(response: Response, what: string): void {
  const opaque = (response as { type?: string }).type === 'opaqueredirect';
  if ((response as { redirected?: boolean }).redirected === true) {
    throw new GenesisMeshError(`${what} was redirected, and the answer is not the NA's; redirects are not followed`,
      'unexpected_redirect', response.status);
  }
  if (!opaque && !REDIRECTS.has(response.status)) return;
  const location = response.headers?.get?.('location');
  throw new GenesisMeshError(
    `${what} was answered with a redirect${location ? ` to ${location}` : ''}; redirects are not followed`,
    'unexpected_redirect', opaque ? 0 : response.status,
  );
}

export interface RetryOptions {
  /** Extra attempts after the first. 0 disables retries. */
  attempts: number;
  /**
   * First backoff delay in milliseconds, doubled per attempt, at most 60 seconds. Default 200.
   * When the NA answers with `Retry-After`, the retry waits at least that long; when it asks for
   * more than 60 seconds the request is not retried and the error carries `retryAfterSeconds`.
   */
  baseDelayMs?: number;
}

export interface ClientOptions {
  /** Base URL of the NA (or its load balancer), e.g. "http://127.0.0.1:9443". No trailing slash needed. */
  baseUrl?: string;
  /**
   * Several NA instances sharing one database (v0.60 HA), used without a load
   * balancer. Requests go to one instance; idempotent requests move to the next
   * on a transport failure or 502/503/504. A non-idempotent request moves only
   * when the connection was refused or unreachable (it never reached the NA);
   * otherwise it is not replayed and the next request starts elsewhere.
   */
  baseUrls?: string[];
  /**
   * Base64-encoded raw Ed25519 seed (32 bytes, from operator.key), in standard, padded base64 without whitespace
   * (trim what you read from a file). Required for admin routes unless `signer` is set.
   */
  signingKeyBase64?: string;
  /** Key ID sent in X-Admin-Key-Id - must match a key registered with the NA. Ignored when `signer` is set. */
  keyId?: string;
  /** Operator signer for admin routes (e.g. backed by an HSM). Takes precedence over `signingKeyBase64`. */
  signer?: Signer;
  /**
   * The NA's public key, which admin signatures name as their audience. When
   * omitted it is read once from the NA's public `/sovereign.json`
   * (`network_authority.public_key`).
   */
  audience?: string;
  /** Request timeout: a whole number of milliseconds from 1 to 2147483647 (checked by the constructor, 1.11.0). Default 10 000. */
  timeout?: number;
  /** Retries for idempotent requests on network errors, 429, 502, 503 and 504. Off by default. */
  retry?: RetryOptions;
  /**
   * Extra headers on every request (e.g. for an API gateway in front of the NA): a plain object. A name or value
   * HTTP cannot carry is refused by the constructor (1.11.0).
   */
  headers?: Record<string, string>;
  /**
   * The `fetch` requests are sent with, for a test or another runtime. It is called with `redirect: 'manual'` and
   * must honour it: one that follows a redirect sends a signed request on to the origin the answer names.
   */
  fetch?: typeof globalThis.fetch;
  /**
   * Durable storage for signed execution records not yet admitted (v1.2.0),
   * e.g. `new FileOutbox('/var/lib/app/gm-outbox')`. With one,
   * `governedAction` keeps every record until the NA admits it; see
   * `evidenceStore.flushPending`.
   */
  outbox?: EvidenceOutbox;
  /**
   * Durable storage for signed observations and break-glass records not yet
   * admitted (v1.3.0), e.g. `new FileRecordOutbox('/var/lib/app/gm-records')`,
   * in a directory of its own. `governedAction` with `breakGlass` needs one;
   * see `evidenceStore.flushRecords`.
   */
  recordOutbox?: RecordOutbox;
}

export type Query = Record<string, string | number | boolean | undefined | null>;

interface RequestSpec {
  method: 'GET' | 'POST';
  path: string;
  query?: Query;
  body?: unknown;
  admin: boolean;
  idempotent: boolean;
}

type BufferedResponse = Pick<Response, 'ok' | 'status' | 'text'> & { retryAfter?: string | null };

const RETRYABLE_STATUS = new Set([429, 502, 503, 504]);

/**
 * Refuse a request path with a dot segment (`.` or `..`, also percent-encoded as `%2e`),
 * before anything is signed or sent (1.8.0). URL parsing resolves dot segments, so the
 * request would reach another route: `encodeURIComponent` keeps `/`, `?`, `#` and `%`
 * inside a caller's ID, but leaves `.` and `..` as they are.
 */
/**
 * True for a header value fetch sends: Latin-1 without NUL, CR or LF inside.
 * Whitespace around it, a line break included, is what fetch strips.
 */
function headerValue(value: unknown): boolean {
  return typeof value === 'string' && !/[^\t\x20-\x7e\x80-\xff]/.test(value.replace(/^[\t\n\r ]+|[\t\n\r ]+$/g, ''));
}

function checkPathSegments(path: string): void {
  const segment = path.split('?')[0]!.split('/').find(s => /^(?:\.|%2e){1,2}$/i.test(s));
  if (segment !== undefined) {
    throw new GenesisMeshError(
      `the request path ${JSON.stringify(path)} has the segment ${JSON.stringify(segment)}, which would address another route`,
      'invalid_path_segment', 0,
    );
  }
}

/** The query parameters `buildPath` sends, as strings (undefined and null are not sent). */
function sentQuery(query?: Query): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== undefined && value !== null) out[key] = String(value);
  }
  return out;
}

export function buildPath(path: string, query?: Query): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null) params.append(key, String(value));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

const FAILOVER_STATUS = new Set([502, 503, 504]);

/** Errors meaning no connection was made, so the request was never sent. */
const CONNECT_FAILURE_CODES = new Set([
  'ECONNREFUSED', 'ENOTFOUND', 'EHOSTUNREACH', 'ENETUNREACH', 'EAI_AGAIN', 'UND_ERR_CONNECT_TIMEOUT',
]);

/** The endpoint (its position) a failed NA-key lookup went to: the requests waiting for it failed there. */
const lookupEndpoint = new WeakMap<object, number>();

/** Where an attempt went: the endpoint's position, read when it was sent. */
interface Sent {
  at: number;
}

/** The NA public key lookup answered as an instance that is down or busy: the request was never sent (1.3.1). */
function lookupOutage(err: unknown): boolean {
  return err instanceof GenesisMeshError && err.code === 'na_public_key_unavailable' && RETRYABLE_STATUS.has(err.status);
}

function isConnectFailure(err: unknown): boolean {
  const cause = (err as { cause?: { code?: unknown; errors?: { code?: unknown }[] } } | undefined)?.cause;
  if (!cause) return false;
  if (typeof cause.code === 'string' && CONNECT_FAILURE_CODES.has(cause.code)) return true;
  return Array.isArray(cause.errors) && cause.errors.length > 0
    && cause.errors.every(e => typeof e?.code === 'string' && CONNECT_FAILURE_CODES.has(e.code));
}

export class HttpTransport {
  /** Every configured NA endpoint, in preference order. */
  readonly baseUrls: readonly string[];
  private active = 0;
  /** Key ID sent in X-Admin-Key-Id. */
  readonly keyId: string;
  private readonly signer?: Signer;
  private audience?: Promise<string>;
  private readonly timeout: number;
  private readonly retry: Required<RetryOptions>;
  private readonly headers: Record<string, string>;
  private readonly _fetch: typeof globalThis.fetch;

  constructor(options: ClientOptions) {
    const urls = options.baseUrls ?? (options.baseUrl !== undefined ? [options.baseUrl] : []);
    if (!Array.isArray(urls) || urls.length === 0 || urls.some(u => typeof u !== 'string' || !/^https?:\/\//.test(u))) {
      throw new InvalidArgumentError('baseUrl or baseUrls must give at least one http(s) URL');
    }
    if (options.baseUrl !== undefined && options.baseUrls !== undefined) {
      throw new InvalidArgumentError('pass either baseUrl or baseUrls, not both');
    }
    this.baseUrls = Object.freeze(urls.map(u => u.replace(/\/$/, '')));
    this.signer = options.signer
      ?? (options.signingKeyBase64
        ? seedSigner(options.signingKeyBase64, options.keyId ?? 'operator-local')
        : undefined);
    this.keyId = this.signer?.keyId ?? options.keyId ?? 'operator-local';
    if (options.audience !== undefined) this.audience = Promise.resolve(options.audience);
    this.timeout = options.timeout ?? 10_000;
    // A timer takes at most 2^31 - 1 ms: past that Node fires it after 1 ms.
    if (!Number.isInteger(this.timeout) || this.timeout < 1 || this.timeout > 0x7fff_ffff) {
      throw new InvalidArgumentError('timeout must be a whole number of milliseconds from 1 to 2147483647');
    }
    this.retry = { attempts: options.retry?.attempts ?? 0, baseDelayMs: options.retry?.baseDelayMs ?? 200 };
    if (!Number.isSafeInteger(this.retry.attempts) || this.retry.attempts < 0 || this.retry.attempts > 10
      || !Number.isFinite(this.retry.baseDelayMs) || this.retry.baseDelayMs < 0 || this.retry.baseDelayMs > 60_000) {
      throw new InvalidArgumentError('retry requires 0..10 attempts and a finite baseDelayMs between 0 and 60000');
    }
    if (options.headers !== undefined && (typeof options.headers !== 'object' || options.headers === null
      || Object.getPrototypeOf(options.headers) !== Object.prototype)) {
      throw new InvalidArgumentError('headers must be a plain object of header names and values');
    }
    this.headers = { ...options.headers };
    for (const [name, value] of Object.entries(this.headers)) {
      // What fetch would refuse at every request, and report as a failed connection.
      if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) || !headerValue(value)) {
        throw new InvalidArgumentError(`the header ${JSON.stringify(name)} is not a header HTTP can carry`);
      }
    }
    // The key ID is sent as a header and signed as it is: one fetch would change or refuse is refused here.
    if (!headerValue(this.keyId) || this.keyId !== this.keyId.trim()) {
      throw new InvalidArgumentError('keyId is not a value an HTTP header can carry');
    }
    this._fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /** The endpoint requests currently go to. */
  get baseUrl(): string {
    return this.baseUrls[this.active] as string;
  }

  /**
   * Move past the endpoint at `used`, the position a failed attempt went to.
   * Attempts that failed at one endpoint together move once; one that failed
   * at an endpoint already left behind moves nothing (no-op with one endpoint).
   */
  private failover(used: number): void {
    if (this.baseUrls.length > 1 && this.active === used) this.active = (used + 1) % this.baseUrls.length;
  }

  /** Whether this client has an operator signer for admin requests. */
  get canSign(): boolean {
    return this.signer !== undefined;
  }

  /** Signed admin POST. Not retried unless `idempotent` is set. */
  async adminPost<T>(path: string, body: unknown, idempotent = false): Promise<T> {
    const response = await this._send({ method: 'POST', path, body, admin: true, idempotent });
    return this._parse<T>(response);
  }

  /** Signed admin GET (the NA verifies the signature over an empty body). */
  async adminGet<T>(path: string, query?: Query): Promise<T> {
    const response = await this._send({ method: 'GET', path, query, admin: true, idempotent: true });
    return this._parse<T>(response);
  }

  /** Signed admin GET returning the raw response text (e.g. NDJSON export). */
  async adminGetText(path: string, query?: Query): Promise<string> {
    const response = await this._send({ method: 'GET', path, query, admin: true, idempotent: true });
    if (!response.ok) return this._parse<never>(response);
    return response.text();
  }

  /**
   * Unauthenticated POST. Not retried unless `idempotent` is set: every verification route
   * (and `disclosure/prove`, which reads no NA state) and every record submission passes `true`.
   */
  async publicPost<T>(path: string, body: unknown, idempotent = false): Promise<T> {
    const response = await this._send({ method: 'POST', path, body, admin: false, idempotent });
    return this._parse<T>(response);
  }

  async publicGet<T>(path: string, query?: Query): Promise<T> {
    const response = await this._send({ method: 'GET', path, query, admin: false, idempotent: true });
    return this._parse<T>(response);
  }

  private async _send(spec: RequestSpec): Promise<BufferedResponse> {
    checkPathSegments(spec.path);
    // Idempotent requests may try every other endpoint once, plus the
    // configured retries (with backoff). Non-idempotent requests move to
    // another endpoint only when the connection was never established; after
    // any other failure they are not replayed, and the next request starts at
    // another endpoint.
    const failovers = this.baseUrls.length - 1;
    const retries = spec.idempotent ? this.retry.attempts : 0;
    let failoversLeft = failovers;
    let retriesUsed = 0;
    // The wait each endpoint asked for in this round (Retry-After), by endpoint.
    const asked = new Map<number, number | null>();
    for (;;) {
      let response: BufferedResponse | undefined;
      let error: GenesisMeshError | undefined;
      const sent: Sent = { at: this.active };
      try {
        response = await this._attempt(spec, sent);
      } catch (err) {
        if (!(err instanceof NetworkError) && !lookupOutage(err)) throw err;
        error = err as GenesisMeshError;
      }
      // The instance's status: the response's, or the key lookup's that kept the request unsent (1.3.1).
      const status = response?.status ?? (error instanceof NetworkError ? undefined : error?.status);
      asked.set(sent.at, response ? retryAfterSeconds(response.retryAfter) : error?.retryAfterSeconds ?? null);
      const failoverWorthy = error instanceof NetworkError || (status !== undefined && FAILOVER_STATUS.has(status));
      if (failoverWorthy) this.failover(sent.at);
      // A request that may have reached an instance is replayed elsewhere only
      // if it is idempotent; one that never connected (or was never sent) can always move on.
      const mayMove = spec.idempotent || (error instanceof NetworkError ? error.connectFailed : error !== undefined);
      if (failoverWorthy && mayMove && failoversLeft > 0) {
        failoversLeft -= 1;
        continue;
      }
      const retryable = error instanceof NetworkError || (status !== undefined && RETRYABLE_STATUS.has(status));
      // The NA's Retry-After is honoured: no retry before it has passed, and none at all when it
      // asks for longer than the longest backoff (the refusal is returned with its wait instead).
      // The wait is the one asked by the endpoint the retry goes to.
      const wait = this._retryDelay(retriesUsed, asked.get(this.active) ?? null);
      if (retryable && retriesUsed < retries && wait !== undefined) {
        await new Promise(resolve => setTimeout(resolve, wait));
        asked.clear();
        retriesUsed += 1;
        failoversLeft = failovers;
        continue;
      }
      if (error !== undefined) throw error;
      return response as BufferedResponse;
    }
  }

  /** One request to the active endpoint, with the body fully read (a dropped body is a NetworkError). */
  private async _attempt(spec: RequestSpec, sent: Sent): Promise<BufferedResponse> {
    const res = await this._once(spec, sent);
    refuseRedirect(res, `${spec.method} ${spec.path}`);
    let body: string | ArrayBuffer;
    try {
      // The bytes, so a body that is not UTF-8 is refused rather than repaired.
      body = typeof res.arrayBuffer === 'function' ? await res.arrayBuffer() : await res.text();
    } catch {
      // The NA answered: whatever it did is done. Named apart from a request that never arrived.
      throw new NetworkError(`Failed to read response body (${spec.method} ${spec.path})`, 'response_body_unreadable');
    }
    return {
      ok: res.ok, status: res.status, retryAfter: res.headers?.get?.('retry-after') ?? null,
      text: async () => (typeof body === 'string' ? body : decodeUtf8(body)),
    };
  }

  /** Unauthenticated GET against one specific endpoint (no failover), e.g. per-instance readiness. */
  async publicGetAt<T>(baseUrl: string, path: string): Promise<{ status: number; body: T }> {
    checkPathSegments(path);
    const url = baseUrl.replace(/\/$/, '') + path;
    let response: Response;
    try {
      response = await this._fetch(url, { method: 'GET', headers: { ...this.headers }, redirect: 'manual', signal: AbortSignal.timeout(this.timeout) });
    } catch (err) {
      throw new NetworkError(`GET ${url} failed: ${(err as Error).message}`);
    }
    refuseRedirect(response, `GET ${url}`);
    try {
      const text = typeof response.arrayBuffer === 'function' ? decodeUtf8(await response.arrayBuffer()) : await response.text();
      return { status: response.status, body: parseJson(text) as T };
    } catch (err) {
      if (refusedForm(err)) throw err;
      throw new NetworkError(`Failed to parse response body from ${url} (HTTP ${response.status})`);
    }
  }

  private async _once(spec: RequestSpec, sent: Sent): Promise<Response> {
    const headers: Record<string, string> = { ...this.headers };
    if (spec.admin) {
      if (!this.signer) {
        throw new InvalidArgumentError('signingKeyBase64 is required for admin routes (or pass a signer)');
      }
      let audience: string;
      try {
        audience = await this._audience();
      } catch (err) {
        // The request failed where the lookup it waited for went.
        sent.at = lookupEndpoint.get(err as object) ?? sent.at;
        // 1.3.1: an answer from the NA's side (a 403 from a firewall, a 404) keeps its status
        // (`na_public_key_unavailable`); only a lookup that got no answer is a network error.
        if (!(err instanceof NetworkError)) throw err;
        // The request itself was never sent, so it may move to another
        // instance like a refused connection, idempotent or not.
        const error = new NetworkError(
          `${spec.method} ${spec.path} not sent: ${(err as Error).message}`,
        );
        error.connectFailed = true;
        error.cause = err.cause;
        throw error;
      }
      Object.assign(headers, await buildAdminHeadersWithSigner({
        method: spec.method,
        path: decodeURIComponent(spec.path),
        query: sentQuery(spec.query),
        audience,
        body: spec.method === 'GET' ? {} : spec.body,
      }, this.signer));
    }
    // A request is for the NA it was signed for: a redirect is not followed.
    const init: RequestInit = { method: spec.method, headers, redirect: 'manual', signal: AbortSignal.timeout(this.timeout) };
    if (spec.method === 'POST') {
      headers['Content-Type'] = 'application/json';
      init.body = canonicalJson(spec.body);
    }
    const path = buildPath(spec.path, spec.query);
    sent.at = this.active;
    try {
      return await this._fetch(this.baseUrls[sent.at] + path, init);
    } catch (err) {
      const error = new NetworkError(`${spec.method} ${spec.path} failed: ${(err as Error).message}`);
      error.connectFailed = isConnectFailure(err);
      error.cause = err;
      throw error;
    }
  }

  /**
   * The NA's public key for admin signatures, read once from `/sovereign.json`.
   * A lookup that gets no answer throws `NetworkError`; any answer without the
   * key throws `na_public_key_unavailable` with the answer's HTTP status (1.3.1).
   */
  private _audience(): Promise<string> {
    if (!this.audience) {
      const at = this.active;
      const url = this.baseUrls[at] + '/sovereign.json';
      const pending = (async () => {
        let response: Response;
        try {
          response = await this._fetch(url, { method: 'GET', headers: { ...this.headers }, redirect: 'manual', signal: AbortSignal.timeout(this.timeout) });
        } catch (err) {
          const error = new NetworkError(`GET ${url} failed: ${(err as Error).message}`);
          error.cause = err;
          throw error;
        }
        refuseRedirect(response, `GET ${url}`);
        let key: unknown;
        try {
          const text = typeof response.arrayBuffer === 'function' ? decodeUtf8(await response.arrayBuffer()) : await response.text();
          key = (parseJson(text) as { network_authority?: { public_key?: unknown } } | null)?.network_authority?.public_key;
        } catch {
          key = undefined;
        }
        if (response.status !== 200 || typeof key !== 'string' || !key) {
          const unavailable = new GenesisMeshError(
            `Could not read the NA public key from /sovereign.json (HTTP ${response.status})`, 'na_public_key_unavailable',
            response.status,
          );
          // The lookup's own Retry-After: the request behind it waits for it like any other refusal.
          unavailable.retryAfterSeconds = retryAfterSeconds(response.headers?.get?.('retry-after') ?? null);
          throw unavailable;
        }
        return key;
      })();
      // A failed lookup is retried by the next admin request.
      this.audience = pending.catch(err => {
        this.audience = undefined;
        if (typeof err === 'object' && err !== null) lookupEndpoint.set(err, at);
        throw err;
      });
    }
    return this.audience;
  }

  /** The wait before retry `attempt`: the backoff, or the NA's Retry-After when longer; undefined when that is over the cap. */
  private _retryDelay(attempt: number, asked: number | null): number | undefined {
    const backoff = Math.min(MAX_RETRY_DELAY_MS, this.retry.baseDelayMs * 2 ** attempt);
    if (asked === null) return backoff;
    const askedMs = asked * 1000;
    return askedMs > MAX_RETRY_DELAY_MS ? undefined : Math.max(backoff, askedMs);
  }

  private async _parse<T>(response: BufferedResponse): Promise<T> {
    const refused = (error: GenesisMeshError): GenesisMeshError => {
      error.retryAfterSeconds = retryAfterSeconds(response.retryAfter);
      return error;
    };
    let data: unknown;
    try {
      data = parseJson(await response.text());
    } catch (err) {
      if (response.ok && refusedForm(err)) throw err;
      if (!response.ok) {
        throw refused(new GenesisMeshError(`HTTP ${response.status} with a non-JSON body`, 'unknown', response.status));
      }
      throw new NetworkError(`Failed to parse response body (HTTP ${response.status})`, 'response_body_unreadable');
    }
    if (!response.ok) {
      throw refused(fromHttpError(response.status, (data ?? {}) as Record<string, unknown>));
    }
    // Every route answers a JSON object. A success of another kind (`null`, a list, a string), or the
    // NA's error envelope under a success status, is what something answering in the NA's place
    // gives: an answer this SDK cannot read, not a result.
    if (typeof data !== 'object' || data === null || Array.isArray(data)) {
      throw unreadAnswer(response.status, `the answer is ${data === null ? 'null' : Array.isArray(data) ? 'a list' : `a ${typeof data}`}, not an object`);
    }
    const envelope = (data as { error?: unknown }).error;
    if (typeof envelope === 'object' && envelope !== null && typeof (envelope as { code?: unknown }).code === 'string') {
      throw unreadAnswer(response.status, `a success status carries the error ${(envelope as { code: string }).code}`);
    }
    return data as T;
  }
}

/** The error for a success answer this SDK cannot read as what the route returns: the NA answered, and may have acted. */
export function unreadAnswer(status: number, detail: string): NetworkError {
  return new NetworkError(`HTTP ${status}: ${detail}`, 'response_body_unreadable');
}

/** A page as the route answers it, once its list is seen to be one (`listIn`). */
export async function withList<T extends object>(answer: Promise<T>, field: string): Promise<T> {
  const page = await answer;
  listIn(page, field);
  return page;
}

/**
 * The list a route answers under `field`. An answer without it (`{}`, or the field as another
 * kind) is not the route's: it would otherwise read as `undefined` where a list is promised.
 */
export function listIn<T>(body: object, field: string): T[] {
  const list = (body as Record<string, unknown>)[field];
  if (!Array.isArray(list)) throw unreadAnswer(200, `the answer has no list of ${field}`);
  return list as T[];
}
