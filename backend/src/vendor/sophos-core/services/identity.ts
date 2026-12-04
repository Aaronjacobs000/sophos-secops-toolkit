// SPDX-License-Identifier: MIT
// Adapted from sophos-central-mcp-server (https://github.com/Aaronjacobs000/sophos-mcp),
// src/fusion/identity.ts and src/tools/fusion-identity.ts at release 0.16.0. MIT License,
// Copyright (c) 2026; the full notice is in LICENSE-MIT at the root of this package.
// (SecOps Toolkit local modification, 05/12/2026.)

/**
 * The identity reads SecOps Toolkit makes, on the Sophos Fusion GraphQL
 * endpoint with the tenant's credential: an overview (providers, health,
 * the last posture report run, finding counts), the risk score and its
 * 30-day trend, and one page at a time of identities, open findings and
 * breached credentials. Reads only: no identity write is here.
 */

import { FusionGraphQLError, type FusionClient, type FusionQueryResult } from "../client/fusion-client.js";
import {
  IDENTITY_BREACHES,
  IDENTITY_BREACHES_PAGE,
  IDENTITY_FINDINGS,
  IDENTITY_FINDINGS_PAGE,
  IDENTITY_LIST,
  IDENTITY_OVERVIEW,
  IDENTITY_PAGE,
  IDENTITY_RISK,
} from "../fusion/queries/identity.js";

interface Facet<T = string> {
  value: T;
  count: number;
}

export type IdentityProviderType = "ENTRA" | "ONPREM_AD" | string;
export type FindingSeverityLabel = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type IdentityRiskScoreSeverity = "UNKNOWN" | "INFORMATIONAL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface IdentityOverviewResponse {
  identityProviders: Array<{ id: string; name: string; type: IdentityProviderType; status: string; createdAt: string | null; disabledAt: string | null }> | null;
  identityProviderHealthStatuses: Array<{ provider: string; health: string }> | null;
  lastRanReportTime: string | null;
  allFindings: { statuses: Array<Facet<"OPEN" | "RESOLVED" | "DISMISSED">> } | null;
  openFindings: { severityLabel: Array<Facet<FindingSeverityLabel>>; categories: Array<Facet>; providerTypes: Array<Facet> } | null;
}

export interface IdentityRiskResponse {
  findingOverallRisk: { risk: number; label: string; findingCount: number; percentChange: number; calculatedAt: string } | null;
  findingOverallRiskOverTime: { entries: Array<{ intervalStart: string; intervalEnd: string; risk: number; label: string; findingCount: number }> } | null;
}

export interface IdentityListResponse {
  identities: {
    total: number;
    identities: Array<{
      externalId: string;
      provider: { id: string; name: string; type: IdentityProviderType } | null;
      displayName: string;
      status: string;
      emails: string[] | null;
      userNames: string[] | null;
      isAdmin: boolean;
      isGuest: boolean;
      hasMfa: boolean;
      hasPasswordlessMfa: boolean;
      primaryMfaMethod: string;
      isCompromised: boolean;
      isVip: boolean;
      isAgent: boolean;
      riskScore: number | null;
      riskScoreSeverity: IdentityRiskScoreSeverity;
      lastActiveAt: string | null;
      lastPasswordChangeAt: string | null;
    }>;
  } | null;
}

export interface IdentityFindingsResponse {
  findings: {
    total: number;
    findings: Array<{
      id: string;
      severity: number;
      severityLabel: FindingSeverityLabel;
      isNew: boolean;
      firstSeen: string | null;
      lastSeen: string | null;
      primaryReference: { derivedType: string; displayName: string | null } | null;
      check: { title: string; category: string; providerType: string } | null;
    }>;
  } | null;
}

export interface IdentityBreachesResponse {
  breaches: {
    total: number;
    breaches: Array<{
      username: string;
      domain: string;
      isActive: boolean;
      plaintextPassword: boolean;
      hashPassword: boolean;
      date: string | null;
      publishDate: string | null;
      inactiveAt: string | null;
      identity: { externalId: string; displayName: string | null; provider: { id: string } | null } | null;
      source: { title: string; breachDate: string | null } | null;
    }>;
  } | null;
}

/**
 * True for the error findingOverallRisk gives on a tenant with no identity
 * findings: a null calculatedAt the schema does not allow (05/12/2026).
 */
export function isNoIdentityRiskScore(error: unknown): boolean {
  return error instanceof FusionGraphQLError && error.errors.some((e) => (e.path ?? []).includes("calculatedAt") || (/calculatedAt/.test(e.message ?? "") && /null/i.test(e.message ?? "")));
}

export class IdentityService {
  constructor(private readonly fusion: FusionClient) {}

  overview(tenantId: string): Promise<FusionQueryResult<IdentityOverviewResponse>> {
    return this.fusion.query<IdentityOverviewResponse>(tenantId, IDENTITY_OVERVIEW);
  }

  /** The risk score and its trend, or null when the tenant has no score yet (no identity findings). */
  async risk(tenantId: string): Promise<FusionQueryResult<IdentityRiskResponse> | null> {
    try {
      return await this.fusion.query<IdentityRiskResponse>(tenantId, IDENTITY_RISK);
    } catch (error) {
      if (isNoIdentityRiskScore(error)) return null;
      throw error;
    }
  }

  identities(tenantId: string, offset = 0, limit = IDENTITY_PAGE): Promise<FusionQueryResult<IdentityListResponse>> {
    return this.fusion.query<IdentityListResponse>(tenantId, IDENTITY_LIST, { offset, limit });
  }

  openFindings(tenantId: string, offset = 0, limit = IDENTITY_FINDINGS_PAGE): Promise<FusionQueryResult<IdentityFindingsResponse>> {
    return this.fusion.query<IdentityFindingsResponse>(tenantId, IDENTITY_FINDINGS, { offset, limit });
  }

  breaches(tenantId: string, offset = 0, limit = IDENTITY_BREACHES_PAGE): Promise<FusionQueryResult<IdentityBreachesResponse>> {
    return this.fusion.query<IdentityBreachesResponse>(tenantId, IDENTITY_BREACHES, { offset, limit: Math.min(limit, IDENTITY_BREACHES_PAGE) });
  }
}
