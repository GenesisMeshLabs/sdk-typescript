import { unreadAnswer, type HttpTransport } from './client.js';
import { ServiceUnavailableError } from './errors.js';
import type { EndpointReadiness, HealthStatus, Readiness } from './types.js';

function normalise(body: Record<string, unknown>, ready: boolean): Readiness {
  return { ...(body as unknown as Readiness), status: ready ? 'ready' : 'not_ready', ready };
}

/** A 200 is the NA saying it is ready only when it carries the NA's checks. */
function readyAnswer(body: Record<string, unknown>): Readiness {
  const check = (name: string) => typeof body[name] === 'object' && body[name] !== null;
  if (!check('database') || !check('signing_key')) {
    throw unreadAnswer(200, 'the readiness answer has no database or signing_key check');
  }
  return normalise(body, true);
}

/** Options of {@link HealthClient.readiness}. */
export interface ReadinessOptions {
  /**
   * Sign the read with the client's operator key (the read tier is enough). From core 1.11.2 only
   * a signed read gets `instance` and `db_path`; a probe gets the status and the checks.
   */
  signed?: boolean;
}

/** Liveness, readiness and health of the Network Authority (v0.60). */
export class HealthClient {
  constructor(private readonly http: HttpTransport) {}

  /** Process liveness only (`GET /healthz`). */
  liveness(): Promise<{ status: string }> {
    return this.http.publicGet<{ status: string }>('/healthz');
  }

  /**
   * Readiness (`GET /readyz`): database writable at the expected schema, key
   * loaded, shared state in HA mode, and from 1.5.0 the NA key in its `signing`
   * state (`na_key`; `pending` or `stopped` is not ready). A not-ready NA (503 `service_not_ready`)
   * is returned as `ready: false` with the failing checks, not thrown. With
   * several `baseUrls`, a not-ready instance is skipped for the next one.
   * With `signed`, the read carries the client's operator signature, which a 1.11.2 NA needs
   * before it names its `instance` and `db_path`.
   */
  async readiness(options: ReadinessOptions = {}): Promise<Readiness> {
    try {
      const body = options.signed
        ? await this.http.adminGet<Record<string, unknown>>('/readyz')
        : await this.http.publicGet<Record<string, unknown>>('/readyz');
      return readyAnswer(body);
    } catch (err) {
      if (err instanceof ServiceUnavailableError && err.code === 'service_not_ready') {
        return normalise(err.details, false);
      }
      throw err;
    }
  }

  /** Network, version, boundary policy health and evidence store mode (`GET /health`). */
  health(): Promise<HealthStatus> {
    return this.http.publicGet<HealthStatus>('/health');
  }

  /** Probe every configured endpoint's `/readyz` directly, for monitoring an HA deployment. */
  async endpoints(): Promise<EndpointReadiness[]> {
    return Promise.all(this.http.baseUrls.map(async (baseUrl): Promise<EndpointReadiness> => {
      try {
        const { status, body } = await this.http.publicGetAt<Record<string, unknown>>(baseUrl, '/readyz');
        if (status === 200) return { base_url: baseUrl, reachable: true, ready: true, readiness: readyAnswer(body ?? {}) };
        const details = (body?.['error'] as { details?: Record<string, unknown> } | undefined)?.details;
        return {
          base_url: baseUrl, reachable: true, ready: false,
          ...(details ? { readiness: normalise(details, false) } : {}),
          error: `HTTP ${status}`,
        };
      } catch (err) {
        // An endpoint that answers with a redirect, or with a 200 that is not the NA's, is there,
        // but it is not an NA that is ready.
        const code = (err as { code?: string }).code;
        const answered = code === 'unexpected_redirect' || code === 'response_body_unreadable';
        return { base_url: baseUrl, reachable: answered, ready: false, error: (err as Error).message };
      }
    }));
  }
}
