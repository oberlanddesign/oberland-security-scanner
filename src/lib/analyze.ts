import { load } from "cheerio";
import type { Finding } from "./types";
import type { PageEvidence } from "./http";

export function analyzePage(page: PageEvidence, now = Date.now()): Finding[] {
  const findings: Finding[] = [];
  const add = (finding: Finding) => findings.push(finding);
  const header = (name: string) => String(page.headers[name] ?? "");
  const https = new URL(page.url).protocol === "https:";
  add({
    id: "http-status",
    category: "Website",
    title: "HTTP response",
    status: page.status >= 200 && page.status < 300 ? "pass" : "warn",
    detail: `HTTP ${page.status}; ${page.redirects} redirect(s). Checks below describe the final response.`,
  });
  add({
    id: "https",
    category: "TLS",
    title: "HTTPS transport",
    status: https ? "pass" : "warn",
    detail: https
      ? "The final connection passed Node.js certificate-chain and hostname validation."
      : "The final page was served over unencrypted HTTP.",
    recommendation: https
      ? undefined
      : "Serve the website over HTTPS and redirect HTTP requests to HTTPS.",
  });
  if (page.tls) {
    const days = Math.floor((Date.parse(page.tls.validTo) - now) / 86400000);
    add({
      id: "certificate",
      category: "TLS",
      title: "Certificate expiry",
      status: Number.isFinite(days) ? (days < 30 ? "warn" : "pass") : "unknown",
      detail: `Expires ${page.tls.validTo}; ${Number.isFinite(days) ? `${days} days remaining` : "expiry could not be parsed"}. Issuer: ${page.tls.issuer}.`,
    });
    add({
      id: "tls-version",
      category: "TLS",
      title: "Negotiated TLS",
      status: ["TLSv1.2", "TLSv1.3"].includes(page.tls.protocol ?? "")
        ? "pass"
        : "unknown",
      detail: `${page.tls.protocol ?? "Unknown"}. This is one negotiated connection; older protocol support and cipher suites were not probed.`,
    });
  } else
    add({
      id: "certificate",
      category: "TLS",
      title: "Certificate details",
      status: "unknown",
      detail: "No certificate evidence is available for this response.",
    });
  const hsts = header("strict-transport-security");
  const maxAge = /(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)/i.exec(hsts);
  add({
    id: "hsts",
    category: "Headers",
    title: "Strict Transport Security",
    status: !https
      ? "unknown"
      : maxAge && Number(maxAge[1]) >= 15552000
        ? "pass"
        : "warn",
    detail: !https
      ? "HSTS is only effective over HTTPS."
      : hsts || "No HSTS header observed.",
    recommendation:
      "After confirming HTTPS works reliably, consider max-age of at least 15552000 seconds. Add subdomains only when every subdomain supports HTTPS.",
  });
  const csp = header("content-security-policy");
  const directives = csp.split(";").map((d) => d.trim());
  const hasSource = directives.some((d) =>
    /^(default-src|script-src)\s+\S/i.test(d),
  );
  add({
    id: "csp",
    category: "Headers",
    title: "Content Security Policy",
    status:
      csp && hasSource && !/['"]unsafe-(inline|eval)['"]/.test(csp)
        ? "pass"
        : "warn",
    detail: csp
      ? `Observed: ${csp.slice(0, 1000)}. Presence is a heuristic; policy effectiveness requires a manual review.`
      : "No enforced CSP observed. Report-only policies do not enforce restrictions.",
    recommendation:
      "Use an application-specific enforced policy. Avoid broad sources and unsafe-inline or unsafe-eval where possible.",
  });
  const framing =
    directives.some((d) =>
      /^frame-ancestors\s+(?:'none'|'self')(?:\s|$)/i.test(d),
    ) || /^(DENY|SAMEORIGIN)$/i.test(header("x-frame-options").trim());
  add({
    id: "framing",
    category: "Headers",
    title: "Framing protection",
    status: framing ? "pass" : "warn",
    detail: framing
      ? "A restrictive framing directive or X-Frame-Options value was observed; review the full policy for additional allowed origins."
      : "No recognized restrictive framing policy observed.",
    recommendation:
      "Use frame-ancestors in CSP or X-Frame-Options according to legitimate embedding needs.",
  });
  add({
    id: "nosniff",
    category: "Headers",
    title: "Content type protection",
    status:
      header("x-content-type-options").toLowerCase().trim() === "nosniff"
        ? "pass"
        : "warn",
    detail:
      header("x-content-type-options") ||
      "No X-Content-Type-Options header observed.",
    recommendation:
      "Set X-Content-Type-Options: nosniff and send correct content types.",
  });
  add({
    id: "referrer",
    category: "Headers",
    title: "Referrer policy",
    status:
      /^(no-referrer|same-origin|strict-origin|strict-origin-when-cross-origin)$/.test(
        header("referrer-policy").trim(),
      )
        ? "pass"
        : "info",
    detail:
      header("referrer-policy") ||
      "No explicit policy observed. Browser defaults may apply.",
    recommendation:
      "Choose an explicit policy that fits your privacy and analytics requirements.",
  });
  add({
    id: "permissions",
    category: "Headers",
    title: "Browser permissions",
    status: header("permissions-policy") ? "info" : "warn",
    detail:
      header("permissions-policy") || "No Permissions-Policy header observed.",
    recommendation:
      "Disable unused browser capabilities. The scanner does not validate this policy’s syntax.",
  });
  const contentType = header("content-type");
  if (!/^(text\/html|application\/xhtml\+xml)\b/i.test(contentType)) {
    add({
      id: "seo-unavailable",
      category: "SEO",
      title: "HTML checks",
      status: "unknown",
      detail: `Expected HTML; received ${contentType || "no content type"}.`,
    });
    return findings;
  }
  const $ = load(page.body);
  const title = $("title").first().text().trim();
  const description =
    $('meta[name="description" i]').attr("content")?.trim() ?? "";
  add({
    id: "title",
    category: "SEO",
    title: "Page title",
    status: title ? "pass" : "warn",
    detail: title
      ? `${title.slice(0, 300)} (${title.length} characters).`
      : "No non-empty page title found in server-delivered HTML.",
  });
  add({
    id: "description",
    category: "SEO",
    title: "Meta description",
    status: description ? "pass" : "warn",
    detail: description
      ? description.slice(0, 500)
      : "No non-empty meta description found.",
  });
  const canonical = $('link[rel~="canonical" i]').attr("href");
  let validCanonical = false;
  try {
    validCanonical =
      !!canonical && ["http:", "https:"].includes(new URL(canonical).protocol);
  } catch {
    /* Missing or relative canonical. */
  }
  add({
    id: "canonical",
    category: "SEO",
    title: "Canonical URL",
    status: validCanonical ? "pass" : "info",
    detail:
      canonical?.slice(0, 500) ||
      "No canonical link found. This is not necessarily a defect.",
    recommendation:
      "Use an appropriate absolute canonical URL where duplicate URLs exist. Its destination is not fetched.",
  });
  const h1 = $("h1");
  add({
    id: "h1",
    category: "SEO",
    title: "Main heading",
    status: h1.length === 1 && h1.first().text().trim() ? "pass" : "info",
    detail: `${h1.length} H1 element(s) found. Heading structure requires contextual review.`,
  });
  const robots = [
    $('meta[name="robots" i]')
      .map((_i, el) => $(el).attr("content"))
      .get()
      .join("; "),
    header("x-robots-tag"),
  ]
    .filter(Boolean)
    .join("; ");
  add({
    id: "robots",
    category: "SEO",
    title: "Indexing directives",
    status: /\b(noindex|none)\b/i.test(robots) ? "info" : "pass",
    detail:
      robots ||
      "No noindex directive observed in generic robots meta or X-Robots-Tag. This does not prove indexability.",
    recommendation:
      "Confirm that the directives match the intended audience. robots.txt, bot-specific rules and search-engine indexing are not checked.",
  });
  add({
    id: "language",
    category: "SEO",
    title: "Document language",
    status: $("html").attr("lang")?.trim() ? "pass" : "warn",
    detail: $("html").attr("lang") || "No document language declared.",
  });
  return findings;
}
