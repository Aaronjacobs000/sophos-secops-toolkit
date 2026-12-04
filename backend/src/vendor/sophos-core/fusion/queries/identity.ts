// SPDX-License-Identifier: MIT
// Adapted from sophos-central-mcp-server (https://github.com/Aaronjacobs000/sophos-mcp),
// src/fusion/queries/identity.ts, identity-findings.ts, identity-posture.ts and
// identity-compromise.ts at release 0.16.0. MIT License, Copyright (c) 2026; the full notice
// is in LICENSE-MIT at the root of this package. (SecOps Toolkit local modification, 05/12/2026.)

/**
 * Identity, Identity Findings, Identity Posture and Dark Web Intelligence
 * GraphQL API v1 documents (released 03/12/2026), trimmed to the reads the
 * identity threat posture report shows. All five are queries on the shared
 * Fusion endpoint. SecOps Toolkit's read-only guard allows exactly these
 * documents, compared character for character, so an edit here has to be
 * made in backend/src/sophos/guard.ts as well (a test checks they match).
 * No identity write (setFindingStatus, upsertVIP, deleteVIP) is here.
 *
 * Measured on live tenants 05/12/2026 (sophos-central-mcp-server and this
 * toolkit):
 * - No part of a leaked password is ever selected. Breach.maskedPassword
 *   exists, and a credential leak finding's result (a JSON string) carries
 *   masked_password, so neither maskedPassword nor result is read.
 * - IdentityProvider.license is in the reference but the live schema refuses
 *   it (HTTP 400), so it is not selected.
 * - findingOverallRisk on a tenant with no identity findings is an error
 *   ("the requested element is null which the schema does not allow" at
 *   findingOverallRisk.calculatedAt), and since it is a non-null root field
 *   it nulls the whole response. It has a document of its own, and the
 *   service reads that error as "no score yet".
 * - On a tenant with no ITDR license or no connected provider, every read
 *   here answers with empty lists, zero counts or null.
 * - Identities and findings take a page of 1,000; breaches take 500 at most.
 */

/** Rows per page of each list read. */
export const IDENTITY_PAGE = 1_000;
export const IDENTITY_FINDINGS_PAGE = 1_000;
export const IDENTITY_BREACHES_PAGE = 500;

/** Providers and their health, the last posture report run, and finding counts by status, severity, category and provider type. */
export const IDENTITY_OVERVIEW = `query ToolkitIdentityOverview {
  identityProviders { id name type status createdAt disabledAt }
  identityProviderHealthStatuses { provider health }
  lastRanReportTime
  allFindings: findingFacets(query: {}) { statuses { value count } }
  openFindings: findingFacets(query: { statuses: [OPEN] }) {
    severityLabel { value count }
    categories { value count }
    providerTypes { value count }
  }
}`;

/** The tenant's identity risk score now, and one entry a day for the last 30 days. */
export const IDENTITY_RISK = `query ToolkitIdentityRisk {
  findingOverallRisk(module: IDENTITY) { risk label findingCount percentChange calculatedAt }
  findingOverallRiskOverTime(module: IDENTITY, timeRange: {}) {
    entries { intervalStart intervalEnd risk label findingCount }
  }
}`;

/** One page of identities, highest risk band first. */
export const IDENTITY_LIST = `query ToolkitIdentities($offset: Int!, $limit: Int!) {
  identities(input: { offset: { offset: $offset, limit: $limit }, sortBy: RISK_SCORE_SEVERITY, sortOrder: DESC }) {
    total
    identities {
      externalId
      provider { id name type }
      displayName
      status
      emails
      userNames
      isAdmin
      isGuest
      hasMfa
      hasPasswordlessMfa
      primaryMfaMethod
      isCompromised
      isVip
      isAgent
      riskScore
      riskScoreSeverity
      lastActiveAt
      lastPasswordChangeAt
    }
  }
}`;

/** One page of open findings, most severe first. Never selects result, which can carry a masked password. */
export const IDENTITY_FINDINGS = `query ToolkitIdentityFindings($offset: Int64!, $limit: Int64!) {
  findings(query: { statuses: [OPEN] }, sorting: { sortBy: SEVERITY, sortOrder: DESC }, paging: { offset: $offset, limit: $limit }) {
    total
    findings {
      id
      severity
      severityLabel
      isNew
      firstSeen
      lastSeen
      primaryReference { derivedType displayName }
      check { title category providerType }
    }
  }
}`;

/** One page of breached credentials (Dark Web Intelligence), newest published first. Never selects maskedPassword. */
export const IDENTITY_BREACHES = `query ToolkitIdentityBreaches($offset: Int64!, $limit: Int64!) {
  breaches(query: {}, sorting: { sortBy: PUBLISH_DATE, sortOrder: DESC }, paging: { offset: $offset, limit: $limit }) {
    total
    breaches {
      username
      domain
      isActive
      plaintextPassword
      hashPassword
      date
      publishDate
      inactiveAt
      identity { externalId displayName provider { id } }
      source { title breachDate }
    }
  }
}`;
