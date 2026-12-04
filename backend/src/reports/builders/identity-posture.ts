/**
 * Identity threat posture (ITDR) for one tenant, read now: the identity
 * providers Sophos reads, the identity risk score and its 30-day trend, open
 * findings by severity, accounts without MFA, admins, the riskiest
 * identities, and credentials found in breaches (Dark Web Intelligence).
 * No part of a leaked password is ever read, so none can reach the report.
 */

import type { Severity } from "../../data/types.js";
import { isTenantNotOnFusion } from "../../vendor/sophos-core/index.js";
import type { IdentityPosture, IdentityRiskBand, IdentityRow } from "../data.js";
import { IDENTITY_CAPS } from "../live.js";
import { SEVERITIES, SEV_LABEL, kpi, section, sevTone, table, type BuildContext, type BuiltReport } from "../context.js";
import { formatDate, formatDateTime, formatNumber, hourLabel, plural } from "../format.js";
import type { Block, Tone } from "../types.js";

export const NO_IDENTITY_DATA = "No identity data: the tenant has no ITDR license or no connected identity provider.";

const PROVIDER_TYPES: Record<string, string> = { ENTRA: "Microsoft Entra ID", ONPREM_AD: "Active Directory (on-premises)", TAEGIS: "Sophos Fusion" };
const HEALTH: Record<string, string> = { HEALTHY: "Healthy", UNHEALTHY: "Unhealthy", PENDING: "Pending", PROVISIONING_FAILED: "Setup failed" };
const CATEGORIES: Record<string, string> = { ENTRA_CA_GAPS: "Entra ID Conditional Access gaps", VIP_EXPOSURE: "VIP exposure" };
const SUBJECT_TYPES: Record<string, string> = { USER: "User", APP: "App", TENANT: "Tenant setting", GROUP: "Group", DOMAIN: "Domain", DEVICE: "Device", IDENTITY_BREACH: "Breached credential", AGENT: "Agent", UNKNOWN: "Other" };
const MFA_METHODS: Record<string, string> = { Fido2: "FIDO2 security key" };

/** "CREDENTIAL_LEAK" to "Credential leak". */
function sentence(raw: string): string {
  const t = raw.replace(/[_-]+/g, " ").trim().toLowerCase();
  return t.charAt(0).toUpperCase() + t.slice(1);
}

const providerType = (t: string) => PROVIDER_TYPES[t] ?? sentence(t);
const category = (c: string) => CATEGORIES[c] ?? sentence(c);
const mfaMethod = (m: string) => MFA_METHODS[m] ?? m.replace(/([a-z])([A-Z])/g, "$1 $2");

const BANDS: IdentityRiskBand[] = [...SEVERITIES, "none"];
const BAND_LABEL: Record<IdentityRiskBand, string> = { ...SEV_LABEL, none: "No score" };
const bandTone = (b: IdentityRiskBand): Tone => (b === "none" ? "neutral" : sevTone(b));

/** Sophos scores 0 to 1; the report shows it out of 100. */
const outOf100 = (score: number | null) => (score === null ? null : Math.round(score * 100));

/** On-premises Active Directory has no MFA setting, so its accounts are never counted as without MFA. */
function reportsMfa(i: IdentityRow): boolean {
  return i.providerType !== "ONPREM_AD";
}

function failureNote(err: unknown): string {
  if (isTenantNotOnFusion(err)) return "Sophos Fusion does not hold this tenant, so the identity APIs can't read it.";
  const message = err instanceof Error ? err.message : String(err);
  if (/timed out/i.test(message)) return "Sophos did not answer the identity reads in time. Run the report again to retry.";
  return `Sophos refused the identity reads (${message.slice(0, 300)}). The credential may need a role that reads identity data.`;
}

export async function buildIdentityPosture(ctx: BuildContext): Promise<BuiltReport> {
  const tz = ctx.tz;
  const tenant = ctx.scope.tenants[0]!;
  const subject = tenant.name;
  ctx.progress("Reading identity providers, findings and breached credentials");
  let p: IdentityPosture;
  try {
    p = await ctx.source.identity(tenant.id);
  } catch (err) {
    return { subject, summary: [], sections: [section("none", "Identity threat posture", [{ kind: "note", tone: "gap", text: failureNote(err) }])], gaps: [], provenance: [] };
  }
  const read = { label: "Identity data", detail: "Identity, Identity Findings, Identity Posture and Dark Web Intelligence GraphQL, read for this report", asOf: ctx.now };
  const counts = p.findingCounts;
  if (!p.providers.length && !(counts.open + counts.resolved + counts.dismissed)) {
    return { subject, summary: [], sections: [section("none", "Identity threat posture", [{ kind: "note", tone: "gap", text: NO_IDENTITY_DATA }])], gaps: [], provenance: [read] };
  }

  const ids = p.identities;
  const idsSampled = p.identitiesTotal > ids.length;
  const inRead = idsSampled ? `in the ${formatNumber(ids.length)} read` : undefined;
  const mfaScope = ids.filter((i) => reportsMfa(i) && i.status === "ACTIVE" && !i.agent);
  const noMfa = mfaScope.filter((i) => !i.mfa);
  const admins = ids.filter((i) => i.admin);
  const adminsNoMfa = admins.filter((i) => reportsMfa(i) && i.status === "ACTIVE" && !i.mfa);
  const byRisk = (a: IdentityRow, b: IdentityRow) => (b.risk ?? -1) - (a.risk ?? -1) || a.name.localeCompare(b.name);
  const providerName = new Map(p.providers.map((x) => [x.id, x.name]));
  const identityCells = (i: IdentityRow) => ({ name: i.name, account: i.account, provider: providerName.get(i.providerId) ?? i.provider });
  const yes = (v: boolean) => (v ? "Yes" : "No");
  const open = counts.open;
  const sev = p.openBySeverity;
  const severe = sev.critical + sev.high;
  const activeBreaches = p.breaches.filter((b) => b.active).length;
  const warnings = p.warnings.map((w) => ({ kind: "note", tone: "warn", text: `Sophos answered part of a read with an error: ${w}` }) as Block);

  // ---------------------------------------------------------------- providers
  const perProvider = new Map<string, number>();
  for (const i of ids) perProvider.set(i.providerId, (perProvider.get(i.providerId) ?? 0) + 1);
  const unhealthy = p.providers.filter((x) => x.health && x.health !== "HEALTHY" && !x.disabledAt);
  const pb: Block[] = [
    table("providers", "Identity providers", [
      { key: "name", label: "Provider", width: 2.4 },
      { key: "type", label: "Type", width: 2 },
      { key: "status", label: "Status", width: 1 },
      { key: "health", label: "Health", width: 1 },
      { key: "identities", label: "Identities", format: "number", width: 1 },
      { key: "connected", label: "Connected", format: "date", width: 1.2 },
    ], p.providers.map((x) => ({ name: x.name, type: providerType(x.type), status: x.disabledAt ? "Disabled" : sentence(x.status), health: x.health ? HEALTH[x.health] ?? sentence(x.health) : "Not given", identities: perProvider.get(x.id) ?? 0, connected: x.createdAt })), { empty: "No identity provider is connected." }),
    { kind: "facts", items: [{ label: "Posture reports last ran", value: p.lastPostureRun ? formatDateTime(p.lastPostureRun, tz) : "Never" }] },
  ];
  if (unhealthy.length) pb.push({ kind: "note", tone: "warn", text: `${plural(unhealthy.length, "provider")} not healthy (${unhealthy.map((x) => `${x.name}: ${HEALTH[x.health!] ?? sentence(x.health!)}`).join(", ")}). Sophos may not be reading all of its data, so the figures below can be incomplete.` });
  pb.push(...warnings);

  // ---------------------------------------------------------------- risk
  const rb: Block[] = [];
  if (p.risk) {
    rb.push({
      kind: "kpis",
      items: [
        kpi("Identity risk", SEV_LABEL[p.risk.band], `${outOf100(p.risk.score)} out of 100`, sevTone(p.risk.band)),
        kpi("Findings counted", formatNumber(p.risk.findingCount)),
        kpi("Calculated", p.risk.calculatedAt ? formatDate(p.risk.calculatedAt, tz) : "-", p.risk.calculatedAt ? `at ${hourLabel(p.risk.calculatedAt, tz)}` : undefined),
      ],
    });
    rb.push({ kind: "series", levels: true, title: "Risk score per day, out of 100 (UTC days)", unit: "out of 100", series: [{ key: "score", label: "Risk score", tone: sevTone(p.risk.band) }], buckets: p.riskTrend.map((e) => ({ label: formatDate(e.at, "UTC").replace(/ \d{4}$/, ""), values: [outOf100(e.score) ?? 0] })), empty: "Sophos has no daily scores for the last 30 days." });
    rb.push(table("risk-trend", "Risk score by day", [
      { key: "day", label: "Day (UTC)", width: 1.4 },
      { key: "score", label: "Score, out of 100", format: "number", width: 1.2 },
      { key: "level", label: "Level", width: 1 },
      { key: "findings", label: "Findings counted", format: "number", width: 1.2 },
    ], [...p.riskTrend].reverse().map((e) => ({ day: formatDate(e.at, "UTC"), score: outOf100(e.score), level: SEV_LABEL[e.band], findings: e.findings })), { pdfRows: 10, empty: "Sophos has no daily scores for the last 30 days." }));
    rb.push({ kind: "note", tone: "info", text: "Sophos works out the identity risk score from the open identity findings, about once a day, on a scale of 0 to 1. The report shows it out of 100." });
  } else {
    rb.push({ kind: "note", tone: "gap", text: "No score yet: Sophos works out the identity risk score from identity findings, and this tenant has none yet." });
  }

  // ---------------------------------------------------------------- findings
  const fb: Block[] = [
    {
      kind: "kpis",
      items: [
        kpi("Open findings", formatNumber(open), `${formatNumber(counts.resolved)} resolved, ${formatNumber(counts.dismissed)} dismissed`),
        kpi("Critical", formatNumber(sev.critical), undefined, sev.critical ? "critical" : undefined),
        kpi("High", formatNumber(sev.high), undefined, sev.high ? "high" : undefined),
        kpi("Medium, low or info", formatNumber(sev.medium + sev.low + sev.info)),
      ],
    },
    { kind: "stack", title: "Open findings by severity", segments: SEVERITIES.map((s) => ({ label: SEV_LABEL[s], value: sev[s], tone: sevTone(s) })) },
    { kind: "bars", title: "By category", unit: "open findings", rows: p.openByCategory.map((c) => ({ label: category(c.value), value: c.count, tone: "accent" as Tone })), empty: "No open finding." },
    { kind: "bars", title: "By what they apply to", unit: "open findings", rows: p.openByProviderType.map((c) => ({ label: providerType(c.value), value: c.count, tone: "accent" as Tone })), empty: "No open finding." },
  ];
  const titles = new Map<string, { count: number; severity: Severity }>();
  for (const f of p.findings) {
    const t = titles.get(f.title);
    if (t) t.count++;
    else titles.set(f.title, { count: 1, severity: f.severity });
  }
  fb.push({ kind: "bars", title: "Most frequent open findings", unit: "open findings", rows: [...titles.entries()].sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0])).slice(0, 10).map(([label, t]) => ({ label, value: t.count, tone: sevTone(t.severity) })), empty: "No open finding." });
  if (p.findingsTotal > p.findings.length) fb.push({ kind: "note", tone: "warn", text: `Sophos holds ${formatNumber(p.findingsTotal)} open findings; the report reads the ${formatNumber(IDENTITY_CAPS.findings)} most severe. The counts above are Sophos's own; the list and the most frequent findings cover only those read.` });
  fb.push(table("findings", "Open findings, most severe first", [
    { key: "severity", label: "Severity", width: 0.9 },
    { key: "title", label: "Finding", width: 3.2 },
    { key: "subject", label: "Subject", width: 2 },
    { key: "subjectType", label: "Subject type", width: 1.2 },
    { key: "category", label: "Category", width: 1.5, pdf: false },
    { key: "appliesTo", label: "Applies to", width: 1.5 },
    { key: "firstSeen", label: "First seen", format: "date", width: 1.1 },
    { key: "lastSeen", label: "Last seen", format: "date", width: 1.1, pdf: false },
    { key: "isNew", label: "New", width: 0.6, pdf: false },
  ], p.findings.map((f) => ({ severity: SEV_LABEL[f.severity], title: f.title, subject: f.subject ?? "", subjectType: SUBJECT_TYPES[f.subjectType] ?? sentence(f.subjectType), category: category(f.category), appliesTo: providerType(f.providerType), firstSeen: f.firstSeen, lastSeen: f.lastSeen, isNew: yes(f.isNew) })), { pdfRows: 40, total: p.findingsTotal > p.findings.length ? p.findingsTotal : undefined, empty: "No open finding." }));

  // ---------------------------------------------------------------- MFA
  const mb: Block[] = [];
  if (!ids.some(reportsMfa)) {
    mb.push({ kind: "note", tone: "gap", text: "No connected provider reports MFA. On-premises Active Directory has no MFA setting; connect Microsoft Entra ID to see MFA." });
  } else {
    mb.push({
      kind: "kpis",
      items: [
        kpi("Active accounts checked", formatNumber(mfaScope.length), inRead ?? "from providers that report MFA"),
        kpi("With MFA", formatNumber(mfaScope.length - noMfa.length), undefined, "good"),
        kpi("Without MFA", formatNumber(noMfa.length), inRead, noMfa.length ? "bad" : undefined),
        kpi("Admins without MFA", formatNumber(adminsNoMfa.length), inRead, adminsNoMfa.length ? "bad" : undefined),
      ],
    });
    const methods = new Map<string, number>();
    for (const i of mfaScope) {
      if (!i.mfa) continue;
      const m = i.mfaMethod ? mfaMethod(i.mfaMethod) : "Not named";
      methods.set(m, (methods.get(m) ?? 0) + 1);
    }
    mb.push({ kind: "bars", title: "Primary MFA method", unit: "accounts", rows: [...methods.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([label, value]) => ({ label, value, tone: "good" as Tone })), empty: "No checked account has MFA." });
    mb.push(table("without-mfa", "Active accounts without MFA", [
      { key: "name", label: "Identity", width: 2.2 },
      { key: "account", label: "Account", format: "mono", width: 2.6 },
      { key: "provider", label: "Provider", width: 1.6 },
      { key: "admin", label: "Admin", width: 0.7 },
      { key: "risk", label: "Risk", width: 0.9 },
      { key: "lastActive", label: "Last active", format: "date", width: 1.1 },
    ], [...noMfa].sort((a, b) => Number(b.admin) - Number(a.admin) || byRisk(a, b)).map((i) => ({ ...identityCells(i), admin: yes(i.admin), risk: BAND_LABEL[i.band], lastActive: i.lastActiveAt })), { pdfRows: 40, empty: "Every checked account has MFA." }));
    mb.push({ kind: "note", tone: "info", text: "Counts active accounts, agents left out, from providers that report MFA. On-premises Active Directory has no MFA setting, so its accounts are not counted; an account synced to Microsoft Entra ID is counted there. Sophos takes the MFA flag from the identity provider, and it can be false where the provider does not say." });
  }

  // ---------------------------------------------------------------- admins
  const ab: Block[] = [
    table("admins", "Admins", [
      { key: "name", label: "Identity", width: 2.2 },
      { key: "account", label: "Account", format: "mono", width: 2.6 },
      { key: "provider", label: "Provider", width: 1.6 },
      { key: "status", label: "Status", width: 0.9 },
      { key: "mfa", label: "MFA", width: 1.4 },
      { key: "passwordless", label: "Passwordless", width: 1, pdf: false },
      { key: "risk", label: "Risk", width: 0.9 },
      { key: "lastActive", label: "Last active", format: "date", width: 1.1 },
      { key: "passwordChanged", label: "Password changed", format: "date", width: 1.1, pdf: false },
    ], [...admins].sort((a, b) => Number(a.mfa) - Number(b.mfa) || byRisk(a, b)).map((i) => ({ ...identityCells(i), status: sentence(i.status), mfa: !reportsMfa(i) ? "Not reported" : i.mfa ? (i.mfaMethod ? mfaMethod(i.mfaMethod) : "Yes") : "None", passwordless: reportsMfa(i) ? yes(i.passwordless) : "Not reported", risk: BAND_LABEL[i.band], lastActive: i.lastActiveAt, passwordChanged: i.lastPasswordChangeAt })), { empty: "No identity is flagged as an admin." }),
    { kind: "note", tone: "info", text: "Sophos takes the admin flag from the identity provider, and it can be false where the provider does not say." },
  ];

  // ---------------------------------------------------------------- identities
  const bandCount = (b: IdentityRiskBand) => ids.filter((i) => i.band === b).length;
  const elevated = ids.filter((i) => i.band !== "none" && i.band !== "info").length;
  const ib: Block[] = [
    {
      kind: "kpis",
      items: [
        kpi("Identities", formatNumber(p.identitiesTotal), `${plural(p.providers.length, "provider")}`),
        kpi("Low risk or above", formatNumber(elevated), inRead, elevated ? "warn" : undefined),
        kpi("Compromised", formatNumber(ids.filter((i) => i.compromised).length), inRead, ids.some((i) => i.compromised) ? "bad" : undefined),
        kpi("VIPs", formatNumber(ids.filter((i) => i.vip).length), inRead),
        kpi("Guests", formatNumber(ids.filter((i) => i.guest).length), inRead),
      ],
    },
    { kind: "stack", title: "Identities by risk", segments: BANDS.map((b) => ({ label: BAND_LABEL[b], value: bandCount(b), tone: bandTone(b) })) },
  ];
  if (idsSampled) ib.push({ kind: "note", tone: "warn", text: `Sophos holds ${formatNumber(p.identitiesTotal)} identities; the report reads ${formatNumber(ids.length)}, highest risk first. The figures and lists in this report cover those read.` });
  ib.push(table("identities", "Identities, riskiest first", [
    { key: "name", label: "Identity", width: 2.2 },
    { key: "account", label: "Account", format: "mono", width: 2.6 },
    { key: "provider", label: "Provider", width: 1.6 },
    { key: "risk", label: "Risk", width: 0.9 },
    { key: "score", label: "Score", format: "number", width: 0.7 },
    { key: "admin", label: "Admin", width: 0.7 },
    { key: "mfa", label: "MFA", width: 0.7 },
    { key: "compromised", label: "Compromised", width: 1 },
    { key: "vip", label: "VIP", width: 0.6, pdf: false },
    { key: "status", label: "Status", width: 0.9, pdf: false },
    { key: "lastActive", label: "Last active", format: "date", width: 1.1 },
  ], [...ids].sort(byRisk).map((i) => ({ ...identityCells(i), risk: BAND_LABEL[i.band], score: outOf100(i.risk), admin: yes(i.admin), mfa: reportsMfa(i) ? yes(i.mfa) : "-", compromised: yes(i.compromised), vip: yes(i.vip), status: sentence(i.status), lastActive: i.lastActiveAt })), { pdfRows: 25, total: idsSampled ? p.identitiesTotal : undefined, empty: "No identity." }));
  ib.push({ kind: "note", tone: "info", text: "Sophos scores each identity from 0 to 1 and bands it critical from 0.8, high from 0.6, medium from 0.4 and low from 0.2. The report shows the score out of 100. A person can have two identities, one in Microsoft Entra ID and one in on-premises Active Directory." });

  // ---------------------------------------------------------------- breaches
  const exposed = (b: { plaintext: boolean; hash: boolean }) => (b.plaintext && b.hash ? "Plain text and hash" : b.plaintext ? "Plain text" : b.hash ? "Hash" : "No");
  const sources = new Map<string, number>();
  for (const b of p.breaches) sources.set(b.source, (sources.get(b.source) ?? 0) + 1);
  const bb: Block[] = [
    {
      kind: "kpis",
      items: [
        kpi("Breached credentials", formatNumber(p.breachesTotal)),
        kpi("Still active", formatNumber(activeBreaches), undefined, activeBreaches ? "bad" : undefined),
        kpi("Password in plain text", formatNumber(p.breaches.filter((b) => b.plaintext).length), undefined, p.breaches.some((b) => b.plaintext) ? "bad" : undefined),
        kpi("Accounts", formatNumber(new Set(p.breaches.map((b) => b.username.toLowerCase())).size)),
      ],
    },
    { kind: "bars", title: "By breach source", unit: "credentials", rows: [...sources.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 10).map(([label, value]) => ({ label, value, tone: "bad" as Tone })), empty: "No credential found in a breach." },
    table("breaches", "Breached credentials, newest first", [
      { key: "account", label: "Account", format: "mono", width: 2.6 },
      { key: "identity", label: "Identity", width: 1.8 },
      { key: "site", label: "Breached site", format: "mono", width: 1.8 },
      { key: "source", label: "Source", width: 1.6 },
      { key: "breached", label: "Breach date", format: "date", width: 1.1 },
      { key: "published", label: "Published", format: "date", width: 1.1, pdf: false },
      { key: "state", label: "Status", width: 1.4 },
      { key: "exposed", label: "Password exposed", width: 1.3 },
    ], p.breaches.map((b) => ({ account: b.username, identity: b.identity ?? "", site: b.site, source: b.source, breached: b.breachedAt, published: b.publishedAt, state: b.active ? "Active" : b.inactiveAt ? `Inactive since ${formatDate(b.inactiveAt, tz)}` : "Inactive", exposed: exposed(b) })), { pdfRows: 40, total: p.breachesTotal > p.breaches.length ? p.breachesTotal : undefined, empty: "No credential found in a breach." }),
    { kind: "note", tone: "info", text: "From Sophos Dark Web Intelligence. The report never reads any part of a leaked password, masked or not: only whether one was exposed, and in what form." },
  ];

  const riskKpi = p.risk ? kpi("Identity risk", SEV_LABEL[p.risk.band], `${outOf100(p.risk.score)} out of 100`, sevTone(p.risk.band)) : kpi("Identity risk", "No score yet", "No identity findings yet");
  return {
    subject,
    summary: [
      riskKpi,
      kpi("Open findings", formatNumber(open), `${formatNumber(severe)} critical or high`, sev.critical ? "critical" : sev.high ? "high" : undefined),
      kpi("Identities", formatNumber(p.identitiesTotal), plural(p.providers.length, "provider")),
      kpi("Without MFA", ids.some(reportsMfa) ? formatNumber(noMfa.length) : "-", ids.some(reportsMfa) ? `of ${plural(mfaScope.length, "active account")}` : "No provider reports MFA", noMfa.length ? "bad" : undefined),
      kpi("Admins", formatNumber(admins.length), `${formatNumber(adminsNoMfa.length)} without MFA`, adminsNoMfa.length ? "bad" : undefined),
      kpi("Breached credentials", formatNumber(p.breachesTotal), `${formatNumber(activeBreaches)} still active`, activeBreaches ? "bad" : undefined),
    ],
    sections: [
      section("providers", "Identity providers", pb),
      section("risk", "Identity risk", rb),
      section("findings", "Open findings", fb),
      section("mfa", "MFA gaps", mb),
      section("admins", "Admins", ab),
      section("identities", "Riskiest identities", ib),
      section("breaches", "Breached credentials", bb),
    ],
    gaps: ["Sophos's Identity Posture API gives only when its posture reports ran, not what they found, so the report shows the last run."],
    provenance: [read, { label: "Identity risk score", detail: p.risk ? "Worked out by Sophos from the open identity findings" : "No score yet", asOf: p.risk?.calculatedAt ?? null }],
  };
}
