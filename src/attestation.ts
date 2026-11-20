import type { HttpTransport } from './client.js';
import { pathSegment } from './errors.js';
import type {
  AttestationList,
  AttestationRecord,
  AttestationStatusRecord,
  AttestationRevocation,
  AttestationStatus,
  AttestationVerification,
  MembershipAttestation,
  RecognitionPolicy,
  RecognitionPolicyRecord,
  SovereignRevocationFeed,
} from './types.js';

export interface IssueAttestationParams {
  subject_id: string;
  roles: string[];
  validity_hours?: number;
  issuer_sovereign_id?: string;
  subject_public_key?: string;
  claims?: Record<string, unknown>;
}

export interface RevokeAttestationParams {
  reason?: string;
}

export interface SaveRecognitionPolicyParams {
  recognition_policy: Record<string, unknown>;
  policy_id?: string;
}

export interface ListAttestationsParams {
  issuer_sovereign_id?: string;
  subject_id?: string;
  status?: AttestationStatus;
}

export interface VerifyAttestationParams {
  attestation: MembershipAttestation;
  /** Defaults to the NA's active recognition policy. */
  recognition_policy?: RecognitionPolicy | Record<string, unknown>;
}

export class AttestationClient {
  constructor(private readonly http: HttpTransport) {}

  /** Issue a signed membership attestation (admin). */
  issue(params: IssueAttestationParams): Promise<MembershipAttestation> {
    return this.http.adminPost<MembershipAttestation>('/admin/attestations', params);
  }

  /** Revoke a membership attestation by ID (admin). */
  async revoke(
    attestationId: string,
    params: RevokeAttestationParams = {},
  ): Promise<AttestationRevocation> {
    return this.http.adminPost<AttestationRevocation>(
      `/admin/attestations/${pathSegment(attestationId)}/revoke`,
      params,
    );
  }

  /** Set the active recognition policy for this sovereign (admin). */
  savePolicy(params: SaveRecognitionPolicyParams): Promise<RecognitionPolicyRecord> {
    return this.http.adminPost<RecognitionPolicyRecord>('/admin/recognition-policy', params);
  }

  /**
   * A stored attestation with its current status.
   * A client with a signing key signs the request (1.10.0), as `list` does; an
   * NA 1.10.0 answers a standard-tier key only for an attestation whose subject
   * it is, and 404 otherwise. An NA 1.10.0 gives the attestation to a signed
   * read only: without a signing key, use `getStatus`.
   */
  async get(attestationId: string): Promise<AttestationRecord> {
    const path = `/attestations/${pathSegment(attestationId)}`;
    return this.http.canSign
      ? this.http.adminGet<AttestationRecord>(path)
      : this.http.publicGet<AttestationRecord>(path);
  }

  /**
   * An attestation's status and lineage, unsigned (1.10.0): `attestation_id`,
   * `status`, `revoked_at`, `revocation_reason`, `reissued_from` and
   * `superseded_by`. An NA before 1.10.0 also returns the attestation.
   */
  async getStatus(attestationId: string): Promise<AttestationStatusRecord> {
    return this.http.publicGet<AttestationStatusRecord>(`/attestations/${pathSegment(attestationId)}`);
  }

  /**
   * Stored attestations, optionally filtered by issuer, subject or status.
   * The NA lists them to operators and gives everyone else the count (1.0.2):
   * a client with a signing key signs the request and gets `attestations`;
   * without one it gets `count`, and only `status` may be used as a filter.
   */
  list(params: ListAttestationsParams = {}): Promise<AttestationList> {
    return this.http.canSign
      ? this.http.adminGet<AttestationList>('/attestations', { ...params })
      : this.http.publicGet<AttestationList>('/attestations', { ...params });
  }

  /** Verify an attestation against a recognition policy (unauthenticated). */
  verify(params: VerifyAttestationParams): Promise<AttestationVerification> {
    return this.http.publicPost<AttestationVerification>('/attestations/verify', params, true);
  }

  /** The NA's active recognition policy (unauthenticated). */
  getPolicy(): Promise<RecognitionPolicy> {
    return this.http.publicGet<RecognitionPolicy>('/recognition-policy');
  }

  /** Signed feed of revoked attestations for an issuer; defaults to this NA (unauthenticated). */
  revocationFeed(issuerSovereignId?: string): Promise<SovereignRevocationFeed> {
    return this.http.publicGet<SovereignRevocationFeed>('/sovereign-revocation-feed', {
      issuer_sovereign_id: issuerSovereignId,
    });
  }
}
