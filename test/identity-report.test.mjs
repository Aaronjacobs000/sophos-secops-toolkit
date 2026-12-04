import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fakeSophos, identityAnswer, IDENTITIES, LEAKED } from "./helpers/fake-sophos.mjs";
import { pdfPages } from "./helpers/pdf.mjs";

const root = mkdtempSync(path.join(tmpdir(), "secops-identity-"));
process.env.SECOPS_DATA_DIR = path.join(root, "data");
process.env.SECOPS_KEY_DIR = path.join(root, "keys");

const { setQuiet } = await import("../backend/dist/log.js");
setQuiet(true);
const { assertReadOnly, ReadOnlyViolationError, EXACT_GRAPHQL_QUERIES, ALLOWED_GRAPHQL_OPERATIONS } = await import("../backend/dist/sophos/guard.js");
const Q = await import("../backend/dist/vendor/sophos-core/fusion/queries/identity.js");
const D = await import("../backend/dist/reports/data.js");
const { REPORTS, NOT_BUILT } = await import("../backend/dist/reports/catalogue.js");
const { checkRequest, runReport } = await import("../backend/dist/reports/runner.js");
const { DemoReportSource } = await import("../backend/dist/reports/demo.js");
const { LiveReportSource } = await import("../backend/dist/reports/source.js");
const { DemoProvider } = await import("../backend/dist/demo/demo-provider.js");
const { DEFAULT_SETTINGS } = await import("../backend/dist/store/settings.js");
const { tableCsv, tableIds, findTable, exportName } = await import("../backend/dist/reports/csv.js");
const { renderPdf } = await import("../backend/dist/reports/pdf/render.js");
const { NO_IDENTITY_DATA } = await import("../backend/dist/reports/builders/identity-posture.js");
const { Engine } = await import("../backend/dist/services/engine.js");
const { EncryptedCache } = await import("../backend/dist/store/cache.js");

const GQL = "https://api.taegis.sophos.com/graphql";
const post = (query, variables = {}) => ({ method: "POST", body: JSON.stringify({ query, variables }) });
const DOCS = {
  ToolkitIdentityOverview: Q.IDENTITY_OVERVIEW,
  ToolkitIdentityRisk: Q.IDENTITY_RISK,
  ToolkitIdentities: Q.IDENTITY_LIST,
  ToolkitIdentityFindings: Q.IDENTITY_FINDINGS,
  ToolkitIdentityBreaches: Q.IDENTITY_BREACHES,
};

// ------------------------------------------------------------------ guard

test("the identity reads pass the guard only as their exact documents, which match the client's copies and select no part of a password", () => {
  for (const [name, doc] of Object.entries(DOCS)) {
    assert.equal(EXACT_GRAPHQL_QUERIES.get(name), doc, `${name}: guard and client copies must match character for character`);
    assert.match(doc, new RegExp(`^query ${name}\\b`));
    assert.ok(!ALLOWED_GRAPHQL_OPERATIONS.has(name), `${name} is not also allowed by name`);
    assertReadOnly(GQL, post(doc, { offset: 0, limit: 10 }));
    // A leaked password is in Breach.maskedPassword and in a credential leak finding's result. Neither is read.
    assert.doesNotMatch(doc, /maskedPassword|masked_password|\bresult\b|findingHistory|\bdiff\b/i, name);
    // The live schema refuses IdentityProvider.license (HTTP 400), and no document writes.
    assert.doesNotMatch(doc, /\blicense\b|\bmutation\b|setFindingStatus|upsertVIP|deleteVIP/, name);
  }
});

test("near misses of the identity documents, the MCP server's broader reads and every identity write are refused", () => {
  const nearMisses = [
    Q.IDENTITY_BREACHES.replace("      username\n", "      username\n      maskedPassword\n"),
    Q.IDENTITY_FINDINGS.replace("      severity\n", "      severity\n      result\n"),
    Q.IDENTITY_OVERVIEW.replace("status createdAt", "status license { name } createdAt"),
    Q.IDENTITY_LIST.replace("sortOrder: DESC", "sortOrder: ASC"),
    Q.IDENTITY_FINDINGS.replace("statuses: [OPEN]", "statuses: [OPEN, RESOLVED]"),
    `${Q.IDENTITY_RISK}\n`,
    ` ${Q.IDENTITY_OVERVIEW}`,
    "query ToolkitIdentityBreaches { breaches { breaches { maskedPassword } } }",
    "query ToolkitIdentityFindings($id: ID!) { finding(id: $id) { result } findingHistory(id: $id) { history { diff } } }",
  ];
  // Refused as not the exact document, or, when the change keeps an argument named query, as more than one operation.
  for (const doc of nearMisses) assert.throws(() => assertReadOnly(GQL, post(doc)), (err) => err instanceof ReadOnlyViolationError && /exact document|one operation/.test(err.message), doc.slice(0, 60));
  for (const doc of [
    "query FusionIdentityBreaches($query: BreachesQuery!) { breaches(query: $query) { breaches { maskedPassword } } }",
    "query FusionIdentityFinding($id: ID!) { finding(id: $id) { result } }",
    "mutation FusionSetIdentityFindingStatus($id: ID!, $status: FindingStatus!) { setFindingStatus(id: $id, status: $status) { id } }",
    "mutation FusionUpsertIdentityVip($vip: VIPInput!) { upsertVIP(vip: $vip) }",
    "mutation FusionDeleteIdentityVip($externalId: String!) { deleteVIP(externalId: $externalId) }",
    `${Q.IDENTITY_OVERVIEW}\nmutation X { deleteVIP(externalId: "x") }`,
  ]) {
    assert.throws(() => assertReadOnly(GQL, post(doc)), ReadOnlyViolationError, doc.slice(0, 60));
  }
});

test("every exact document the guard skips parsing for is one named query and nothing else", () => {
  for (const [name, doc] of EXACT_GRAPHQL_QUERIES) {
    assert.match(doc, new RegExp(`^query ${name}\\b[^{]*\\{`), name);
    assert.doesNotMatch(doc, /\b(mutation|subscription|fragment)\b|#|"/, `${name}: no other operation, comment or string`);
    let depth = 0;
    let closed = -1;
    for (let i = doc.indexOf("{"); i < doc.length; i++) {
      if (doc[i] === "{") depth++;
      if (doc[i] === "}" && --depth === 0) {
        closed = i;
        break;
      }
    }
    assert.equal(closed, doc.length - 1, `${name}: the first operation's braces close at the end of the document`);
  }
  // The exact match runs before parsing, so a body that carries anything else is still refused.
  assert.throws(() => assertReadOnly(GQL, { method: "POST", body: JSON.stringify({ query: Q.IDENTITY_RISK, variables: {}, extensions: {} }) }), /carries only query, variables and operationName/);
  assert.throws(() => assertReadOnly(GQL, { method: "POST", body: JSON.stringify({ query: Q.IDENTITY_RISK, operationName: "FusionSetIdentityFindingStatus" }) }), /operationName must be ToolkitIdentityRisk/);
});

// ------------------------------------------------------------------ mapping

test("identity answers map to the fields the report shows and nothing else", () => {
  const breach = D.mapBreach({ username: "pat@corp.example", domain: "forum.breach.example", isActive: true, plaintextPassword: true, hashPassword: false, maskedPassword: LEAKED.masked, password: LEAKED.plain, date: null, publishDate: "2026-11-21T00:00:00.000000Z", identity: { displayName: "Pat Example" }, source: { title: "Combo list", breachDate: "2026-11-19T00:00:00Z" } });
  assert.deepEqual(Object.keys(breach).sort(), ["active", "breachedAt", "hash", "identity", "inactiveAt", "plaintext", "publishedAt", "site", "source", "username"]);
  assert.equal(breach.breachedAt, Date.parse("2026-11-19T00:00:00Z"), "the source's breach date when the record has none");
  assert.doesNotMatch(JSON.stringify(breach), /q7Zx|Tr0ub4dor|masked/i);
  const ad = D.mapIdentity(IDENTITIES[4]);
  assert.deepEqual([ad.providerType, ad.account, ad.band, ad.lastPasswordChangeAt], ["ONPREM_AD", "CORP\\pat", "info", null], "Go's zero time is no time");
  assert.equal(D.mapIdentity(IDENTITIES[3]).band, "none", "UNKNOWN is no score");
  assert.equal(D.mapIdentity({ ...IDENTITIES[1] }).hasOwnProperty("maskedPassword"), false);
  assert.equal(D.labelSeverity("INFORMATIONAL"), "info");
  assert.equal(D.isoTime("2026-12-03T05:02:03.40567Z"), Date.parse("2026-12-03T05:02:03.405Z"), "microseconds are read");
  const overview = D.mapIdentityOverview(identityAnswer("query ToolkitIdentityOverview", "active").data);
  assert.deepEqual(overview.findingCounts, { open: 3, resolved: 4, dismissed: 1 });
  assert.deepEqual(overview.openBySeverity, { critical: 1, high: 1, medium: 0, low: 0, info: 1 });
  assert.deepEqual(overview.providers.map((p) => p.health), ["HEALTHY", "UNHEALTHY"]);
  assert.ok(!overview.openByCategory.some((c) => c.count === 0), "empty facets are dropped");
});

// ------------------------------------------------------------------ live path, through the guard, against a fake Sophos

async function liveRun(mode) {
  const cache = new EncryptedCache(path.join(root, "data", `identity-${mode}-${Math.random()}.db`));
  await cache.open();
  const fake = fakeSophos({ kind: "tenant", identity: mode });
  const engine = new Engine({ credentialId: `cred-${mode}`, label: "Fake tenant", clientId: "fake-client-id-1234", clientSecret: "fake-client-secret-5678", cache, baseFetch: fake, autoSchedule: false });
  await engine.start();
  const before = fake.requests.length;
  const limiterBefore = engine.limiter.total;
  try {
    const doc = await runReport(checkRequest(engine, { reportId: "identity", timeZone: "Australia/Sydney" }), { source: new LiveReportSource(engine), settings: DEFAULT_SETTINGS });
    const sent = fake.requests.slice(before).filter((r) => r.host !== "id.sophos.com");
    return { doc, sent, limited: engine.limiter.total - limiterBefore };
  } finally {
    engine.stop();
    cache.close();
  }
}

/** Every piece of text a person could get from a run: the document as stored, the PDF on both papers and every CSV. */
function everything(doc) {
  const pdfText = ["a4", "letter"].flatMap((paper) => pdfPages(renderPdf(doc, { paper, csvName: (id) => exportName(doc, "csv", id) })).flatMap((p) => p.texts));
  return [JSON.stringify(doc), ...pdfText, ...tableIds(doc).map((id) => tableCsv(findTable(doc, id), doc.timeZone))].join("\n");
}

test("a live identity report makes five reads through the guard and limiter, and no part of a leaked password reaches the document, the PDF or a CSV", async () => {
  const { doc, sent, limited } = await liveRun("active");
  assert.equal(doc.calls.total, sent.length, "the report counts every call it made");
  assert.equal(limited, sent.length, "every call took a slot from the credential's limiter");
  assert.deepEqual(doc.calls.byKind, { "GraphQL ToolkitIdentityOverview": 1, "GraphQL ToolkitIdentityRisk": 1, "GraphQL ToolkitIdentities": 1, "GraphQL ToolkitIdentityFindings": 1, "GraphQL ToolkitIdentityBreaches": 1 });
  const exact = new Set(Object.values(DOCS));
  for (const r of sent) {
    assert.equal(r.method, "POST");
    assert.ok(exact.has(r.body.query), "only the five exact documents");
  }
  // Sophos (the fake) sent password material the report never asked for: a masked password on a breach and
  // an identity, the plain password on a breach, and a masked password inside a finding's result.
  const all = everything(doc);
  for (const secret of [LEAKED.masked, LEAKED.findingResult, LEAKED.plain, "q7Zx", "m4Kd", "Tr0ub4dor"]) assert.ok(!all.includes(secret), `${secret} reached the report`);
  assert.doesNotMatch(all, /masked_?password/i);
  assert.doesNotMatch(all, /\*\*\*/, "no masked value of any kind");

  assert.equal(doc.reportId, "identity");
  assert.equal(doc.window, null, "current state");
  const summary = Object.fromEntries(doc.summary.map((k) => [k.label, k]));
  assert.deepEqual([summary["Identity risk"].value, summary["Identity risk"].note], ["High", "57 out of 100"]);
  assert.deepEqual([summary["Open findings"].value, summary["Open findings"].note], ["3", "2 critical or high"]);
  // MFA counts active Entra accounts, agents left out: pat (MFA), admin and sam (none). AD accounts are not counted.
  assert.deepEqual([summary["Without MFA"].value, summary["Without MFA"].note], ["2", "of 3 active accounts"]);
  assert.deepEqual([summary.Admins.value, summary.Admins.note], ["1", "1 without MFA"]);
  assert.deepEqual([summary["Breached credentials"].value, summary["Breached credentials"].note], ["2", "1 still active"]);
  assert.deepEqual(doc.sections.map((s) => s.id), ["providers", "risk", "findings", "mfa", "admins", "identities", "breaches"]);
  assert.ok(doc.sections[0].blocks.some((b) => b.kind === "note" && /CORP\.EXAMPLE: Unhealthy/.test(b.text)), "an unhealthy provider is named");
  assert.deepEqual(findTable(doc, "without-mfa").rows.map((r) => r.name), ["Admin Example", "Sam Example"], "admins first");
  assert.equal(findTable(doc, "risk-trend").rows.length, 30);
  assert.deepEqual(findTable(doc, "breaches").rows.map((r) => [r.account, r.identity, r.exposed, r.state]), [
    ["pat@corp.example", "Pat Example", "Plain text", "Active"],
    ["sam@corp.example", "", "Hash", "Inactive since 2 Jan 2026"],
  ]);
  const findings = findTable(doc, "findings").rows;
  assert.deepEqual(findings.map((f) => [f.severity, f.appliesTo]), [["Critical", "Sophos Fusion"], ["High", "Microsoft Entra ID"], ["Info", "Active Directory (on-premises)"]]);
  assert.equal(findTable(doc, "identities").rows[0].score, 72, "scores out of 100, riskiest first");
  const csv = tableCsv(findTable(doc, "breaches"), doc.timeZone);
  assert.match(csv.split("\r\n")[0], /Password exposed/);
});

test("a tenant without ITDR gets the empty state after one call", async () => {
  const { doc, sent } = await liveRun("none");
  assert.equal(sent.length, 1);
  assert.deepEqual(doc.calls.byKind, { "GraphQL ToolkitIdentityOverview": 1 });
  assert.equal(NO_IDENTITY_DATA, "No identity data: the tenant has no ITDR license or no connected identity provider.");
  assert.deepEqual(doc.sections, [{ id: "none", title: "Identity threat posture", blocks: [{ kind: "note", tone: "gap", text: NO_IDENTITY_DATA }] }]);
  assert.deepEqual(doc.summary, []);
  assert.deepEqual(tableIds(doc), [], "nothing to export as CSV");
  const text = pdfPages(renderPdf(doc)).flatMap((p) => p.texts).join(" ");
  assert.match(text.replace(/\s+/g, " "), /No identity data: the tenant has no ITDR license or no connected identity provider\./);
});

test("a tenant with a provider and no findings yet reads no score yet, not an error", async () => {
  const { doc } = await liveRun("no-score");
  assert.equal(doc.calls.total, 5, "the risk read's error is not retried");
  const risk = doc.summary.find((k) => k.label === "Identity risk");
  assert.equal(risk.value, "No score yet");
  const section = doc.sections.find((s) => s.id === "risk");
  assert.deepEqual(section.blocks.map((b) => [b.kind, b.tone]), [["note", "gap"]]);
  assert.match(section.blocks[0].text, /^No score yet: /);
  assert.equal(doc.summary.find((k) => k.label === "Open findings").value, "0");
});

test("a refused or unreachable identity read leaves a report that says why", async () => {
  const { doc } = await liveRun("denied");
  assert.deepEqual(doc.summary, []);
  assert.match(doc.sections[0].blocks[0].text, /^Sophos refused the identity reads \(.*permission denied/);
  const provider = new DemoProvider("tenant");
  try {
    class NotOnFusion extends DemoReportSource {
      async identity() {
        throw new Error("Sophos Fusion API error 503: tenant d3m0 not found or not accessible");
      }
    }
    class Slow extends DemoReportSource {
      async identity() {
        throw new Error("Sophos Fusion API request timed out after 30000ms");
      }
    }
    const run = (source) => runReport(checkRequest(provider, { reportId: "identity" }), { source, settings: DEFAULT_SETTINGS });
    assert.match((await run(new NotOnFusion(provider))).sections[0].blocks[0].text, /^Sophos Fusion does not hold this tenant/);
    assert.match((await run(new Slow(provider))).sections[0].blocks[0].text, /did not answer the identity reads in time/);
  } finally {
    provider.stop();
  }
});

test("lists are read a page at a time up to Sophos's total, and a capped read says so", async () => {
  const { fetchIdentityPosture } = await import("../backend/dist/reports/live.js");
  const asked = [];
  const wrap = (data) => ({ data, warnings: [] });
  const many = Array.from({ length: 2_500 }, (_, i) => ({ ...IDENTITIES[2], externalId: `id-${i}` }));
  const core = {
    identity: {
      overview: async () => wrap(identityAnswer("query ToolkitIdentityOverview", "active").data),
      risk: async () => wrap(identityAnswer("query ToolkitIdentityRisk", "active").data),
      identities: async (_t, offset, limit) => (asked.push(["identities", offset, limit]), wrap({ identities: { total: many.length, identities: many.slice(offset, offset + limit) } })),
      openFindings: async (_t, offset, limit) => (asked.push(["findings", offset, limit]), wrap(identityAnswer("query ToolkitIdentityFindings", "active", { offset, limit }).data)),
      breaches: async (_t, offset, limit) => (asked.push(["breaches", offset, limit]), wrap(identityAnswer("query ToolkitIdentityBreaches", "active", { offset, limit }).data)),
    },
  };
  const full = await fetchIdentityPosture(core, "t1");
  assert.deepEqual(asked, [["identities", 0, 1000], ["identities", 1000, 1000], ["identities", 2000, 1000], ["findings", 0, 1000], ["breaches", 0, 500]]);
  assert.deepEqual([full.identities.length, full.identitiesTotal], [2_500, 2_500]);
  const capped = await fetchIdentityPosture(core, "t1", { identities: 1_000, findings: 3_000, breaches: 2_000 });
  assert.deepEqual([capped.identities.length, capped.identitiesTotal], [1_000, 2_500]);
  class Capped extends DemoReportSource {
    async identity() {
      return capped;
    }
  }
  const provider = new DemoProvider("tenant");
  try {
    const doc = await runReport(checkRequest(provider, { reportId: "identity" }), { source: new Capped(provider), settings: DEFAULT_SETTINGS });
    const notes = doc.sections.find((s) => s.id === "identities").blocks.filter((b) => b.kind === "note" && b.tone === "warn");
    assert.match(notes[0].text, /^Sophos holds 2,500 identities; the report reads 1,000, highest risk first\./);
    assert.equal(findTable(doc, "identities").total, 2_500);
    assert.equal(doc.summary.find((k) => k.label === "Without MFA").value, "1,000");
  } finally {
    provider.stop();
  }
});

// ------------------------------------------------------------------ demo and catalogue

test("the demo identity report fills every section, and a demo partner tenant without ITDR shows the empty state", async () => {
  const provider = new DemoProvider("partner");
  try {
    const run = (tenant) => runReport(checkRequest(provider, { reportId: "identity", tenant: tenant.id, timeZone: "America/Chicago" }), { source: new DemoReportSource(provider), settings: DEFAULT_SETTINGS });
    const doc = await run(provider.tenants[0]);
    assert.deepEqual(doc.sections.map((s) => s.id), ["providers", "risk", "findings", "mfa", "admins", "identities", "breaches"]);
    assert.ok(doc.sections.every((s) => s.blocks.length > 0));
    assert.equal(doc.calls.total, 0, "demo makes no Sophos calls");
    for (const id of tableIds(doc)) assert.ok(findTable(doc, id).rows.length > 0, `${id} has rows`);
    for (const paper of ["a4", "letter"]) {
      const pages = pdfPages(renderPdf(doc, { paper }));
      assert.ok(pages.length >= 5, `${paper}: ${pages.length} pages`);
      assert.ok(pages[0].texts.includes("Identity threat posture"));
    }
    const empty = await run(provider.tenants[4]);
    assert.equal(empty.sections[0].blocks[0].text, NO_IDENTITY_DATA);
    assert.throws(() => checkRequest(provider, { reportId: "identity", tenant: "all" }), /runs on one tenant/);
  } finally {
    provider.stop();
  }
});

test("the catalogue lists the identity report as built, with nothing left saying there is no ITDR API", () => {
  const def = REPORTS.find((r) => r.id === "identity");
  assert.deepEqual([def.title, def.scope, def.windows, def.inputs], ["Identity threat posture", "tenant", null, []]);
  assert.ok(!NOT_BUILT.some((n) => /identity|ITDR/i.test(n.title)));
  assert.match(def.windowNote, /30-day/);
});
