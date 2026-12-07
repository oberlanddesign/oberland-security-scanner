"use client";
import { useState, useRef } from "react";
import type { Category, ScanReport, Status } from "../lib/types";
const categories: Category[] = ["Website", "TLS", "Headers", "DNS", "SEO"];
const labels: Record<Status, string> = {
  pass: "Observed",
  warn: "Review",
  info: "Context",
  unknown: "Not verified",
};
export default function Home() {
  const [key, setKey] = useState("");
  const [target, setTarget] = useState("");
  const [selector, setSelector] = useState("");
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState<ScanReport | null>(null);
  const [filter, setFilter] = useState<Category | "All">("All");
  const resultHeading = useRef<HTMLHeadingElement>(null);
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    setReport(null);
    setFilter("All");
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${key}`,
        },
        body: JSON.stringify({
          target,
          ...(selector ? { selector } : {}),
          authorized: consent,
        }),
        signal: AbortSignal.timeout(35000),
      });
      const body = await response.json();
      if (!response.ok)
        throw new Error(body.error || "Scan failed. Please try again.");
      setReport(body);
      requestAnimationFrame(() => resultHeading.current?.focus());
    } catch (issue) {
      setError(
        issue instanceof Error && issue.name === "TimeoutError"
          ? "The request timed out. Wait a minute before trying again."
          : issue instanceof Error
            ? issue.message
            : "Unable to reach the scanner. Please try again.",
      );
    } finally {
      setBusy(false);
    }
  }
  function download() {
    if (!report) return;
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }),
    );
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "oberland-scan-report.json";
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <>
      <a className="skip" href="#scanner">
        Skip to scanner
      </a>
      <header className="site-header">
        <a
          className="brand"
          href="/"
          aria-label="Oberland Security Scanner home"
        >
          <svg width="30" height="30" viewBox="0 0 30 30" aria-hidden="true">
            <path
              d="M3 23 12 7l5 9 3-5 7 12Z"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinejoin="round"
            />
          </svg>
          <span>
            Oberland<span className="brand-sub">Security Scanner</span>
          </span>
        </a>
        <a href="#method">What gets checked</a>
      </header>
      <main>
        <section className="intro">
          <h1>A clearer view of your website’s public configuration.</h1>
          <p>
            Inspect transport, security headers, DNS and SEO basics in one
            bounded scan. Read the evidence, review the gaps, and export your
            findings.
          </p>
        </section>
        <section
          className="workspace"
          id="scanner"
          aria-labelledby="scan-title"
        >
          <div className="scan-form">
            <h2 id="scan-title">Inspect a domain</h2>
            <p className="muted">
              A public domain you own or have permission to check.
            </p>
            <form onSubmit={submit}>
              <label htmlFor="target">Domain or root URL</label>
              <input
                id="target"
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                placeholder="example.com"
                required
                maxLength={253}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                aria-describedby="target-help"
                disabled={busy}
              />
              <p className="help" id="target-help">
                Defaults to HTTPS. No IP addresses, custom ports or private
                networks.
              </p>
              <label htmlFor="key">Scanner access key</label>
              <input
                id="key"
                type="password"
                value={key}
                onChange={(event) => setKey(event.target.value)}
                autoComplete="off"
                required
                maxLength={1000}
                aria-describedby="key-help"
                disabled={busy}
              />
              <p className="help" id="key-help">
                Provided by your operator. Kept only in this page’s memory.
              </p>
              <details>
                <summary>Optional DKIM check</summary>
                <label htmlFor="selector">Email provider’s DKIM selector</label>
                <input
                  id="selector"
                  value={selector}
                  onChange={(event) => setSelector(event.target.value)}
                  maxLength={63}
                  placeholder="e.g. selector1"
                  autoCapitalize="none"
                  spellCheck={false}
                  disabled={busy}
                />
                <p className="help">
                  Use the exact selector supplied by your email provider. We
                  never guess selectors.
                </p>
              </details>
              <label className="consent">
                <input
                  type="checkbox"
                  checked={consent}
                  onChange={(event) => setConsent(event.target.checked)}
                  required
                  disabled={busy}
                />
                <span>I own this domain or have permission to inspect it.</span>
              </label>
              <button type="submit" disabled={busy}>
                {busy ? "Inspecting domain…" : "Run configuration check"}
              </button>
              <p className="help">
                Up to 25 seconds. Results stay in memory until you leave or run
                another scan.
              </p>
            </form>
            <div role="status" aria-live="polite">
              {busy && (
                <p className="running">
                  Checking the public website and DNS records. Please keep this
                  page open.
                </p>
              )}
            </div>
            {error && (
              <p className="error" role="alert">
                {error}
              </p>
            )}
          </div>
          <aside className="scope" id="method">
            <h2>Evidence before conclusions.</h2>
            <p>
              This scanner reads public configuration. Each finding includes
              what was observed and what still needs your judgment.
            </p>
            <dl>
              <div>
                <dt>TLS</dt>
                <dd>
                  Validated connection, certificate expiry and negotiated
                  protocol.
                </dd>
              </div>
              <div>
                <dt>Security headers</dt>
                <dd>
                  Transport, content policy, framing and browser privacy
                  settings.
                </dd>
              </div>
              <div>
                <dt>DNS & email</dt>
                <dd>SPF, DMARC, optional DKIM, plus MX, NS and CAA records.</dd>
              </div>
              <div>
                <dt>SEO basics</dt>
                <dd>
                  Server-delivered title, description, canonical, headings and
                  indexing hints.
                </dd>
              </div>
            </dl>
            <p className="scope-note">
              Configuration checks help prioritize a review. They do not prove a
              website is secure or guarantee search visibility.
            </p>
          </aside>
        </section>
        {report && (
          <section className="results" aria-labelledby="results-title">
            <div className="results-heading">
              <div>
                <h2 id="results-title" ref={resultHeading} tabIndex={-1}>
                  Inspection results
                </h2>
                <p className="target">{report.target}</p>
                <p className="help">
                  {new Date(report.checkedAt).toLocaleString()} ·{" "}
                  {(report.durationMs / 1000).toFixed(1)} seconds
                </p>
              </div>
              <button className="secondary" onClick={download}>
                Export JSON report
              </button>
            </div>
            <p className="help target">
              Final page: {report.finalUrl} · DNS:{" "}
              {new URL(report.target).hostname}
            </p>
            <div className="filters" role="group" aria-label="Filter findings">
              {(["All", ...categories] as const).map((category) => (
                <button
                  key={category}
                  className="filter"
                  aria-pressed={filter === category}
                  onClick={() => setFilter(category)}
                >
                  {category}
                </button>
              ))}
            </div>
            <p className="help">
              Observed = basic heuristic met · Review = potential gap · Context
              = manual interpretation · Not verified = insufficient evidence
            </p>
            <div className="finding-list">
              {report.findings
                .filter((f) => filter === "All" || f.category === filter)
                .map((finding) => (
                  <article className="finding" key={finding.id}>
                    <div>
                      <span className={`status ${finding.status}`}>
                        {labels[finding.status]}
                      </span>
                      <span className="category">{finding.category}</span>
                    </div>
                    <div>
                      <h3>{finding.title}</h3>
                      <p>{finding.detail}</p>
                      {finding.recommendation && (
                        <details>
                          <summary>Review guidance</summary>
                          <p>{finding.recommendation}</p>
                        </details>
                      )}
                    </div>
                  </article>
                ))}
            </div>
            <details className="limitations">
              <summary>Scope and limitations</summary>
              <ul>
                {report.limitations.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </details>
          </section>
        )}
      </main>
      <footer>
        <span>Oberland Security Scanner · v0.1.0</span>
        <span>Self-hosted · MIT licensed · No analytics</span>
      </footer>
    </>
  );
}
