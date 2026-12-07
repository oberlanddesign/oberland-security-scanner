import { describe, expect, it } from "vitest";
import { analyzePage } from "../src/lib/analyze";
import { analyzeMailRecord } from "../src/lib/dns";
import type { PageEvidence } from "../src/lib/http";
const page: PageEvidence = {
  url: "https://example.com/",
  status: 200,
  redirects: 0,
  headers: { "content-type": "text/html" },
  body: '<html lang="en"><title>Example</title><meta name="description" content="A website"><meta name="robots" content="noindex"><h1>Hello</h1></html>',
};
describe("evidence interpretation", () => {
  it("reports missing headers and actual HTML evidence", () => {
    const findings = analyzePage(page);
    expect(findings.find((f) => f.id === "hsts")?.status).toBe("warn");
    expect(findings.find((f) => f.id === "title")?.detail).toContain("Example");
    expect(findings.find((f) => f.id === "robots")?.status).toBe("info");
    expect(findings.find((f) => f.id === "certificate")?.status).toBe(
      "unknown",
    );
  });
  it("does not treat report-only CSP or zero HSTS age as protection", () => {
    const findings = analyzePage({
      ...page,
      headers: {
        "content-security-policy-report-only": "default-src 'none'",
        "strict-transport-security": "max-age=0",
      },
    });
    expect(findings.find((f) => f.id === "csp")?.status).toBe("warn");
    expect(findings.find((f) => f.id === "hsts")?.status).toBe("warn");
  });
  it("skips HTML heuristics on non-HTML responses", () =>
    expect(
      analyzePage({
        ...page,
        headers: { "content-type": "application/json" },
      }).find((f) => f.id === "seo-unavailable")?.status,
    ).toBe("unknown"));
  it("separates DNS failure from absence", () => {
    expect(
      analyzeMailRecord("SPF", {
        records: [],
        absent: false,
        error: "ETIMEOUT",
      }).status,
    ).toBe("unknown");
    expect(analyzeMailRecord("SPF", { records: [], absent: true }).status).toBe(
      "warn",
    );
  });
  it.each(["v=spf1 +all", "v=spf1 all", "v=spf1 ?all"])(
    "flags permissive SPF %s",
    (record) =>
      expect(
        analyzeMailRecord("SPF", { records: [record], absent: false }).status,
      ).toBe("warn"),
  );
  it("flags duplicate policies and revoked keys", () => {
    expect(
      analyzeMailRecord("SPF", {
        records: ["v=spf1 -all", "v=spf1 ~all"],
        absent: false,
      }).status,
    ).toBe("warn");
    expect(
      analyzeMailRecord("DMARC", {
        records: ["v=DMARC1; p=none"],
        absent: false,
      }).status,
    ).toBe("warn");
    expect(
      analyzeMailRecord("DKIM", { records: ["v=DKIM1; p="], absent: false })
        .status,
    ).toBe("warn");
  });
  it("does not assert complete validity for a record with unexpanded dependencies", () =>
    expect(
      analyzeMailRecord("SPF", {
        records: ["v=spf1 include:example.com -all"],
        absent: false,
      }).status,
    ).toBe("info"));
});
