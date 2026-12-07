import { analyzePage } from "./analyze";
import { inspectDns } from "./dns";
import { fetchPage } from "./http";
import { parseTarget, validateSelector, ScanError } from "./target";
import type { ScanReport } from "./types";

export async function scan(
  target: string,
  selector?: string,
): Promise<ScanReport> {
  const url = parseTarget(target);
  if (selector) validateSelector(selector);
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25000);
  try {
    // Validate and retrieve the website first. No additional DNS work for blocked targets.
    const page = await fetchPage(url, controller.signal);
    const dns = await inspectDns(url.hostname, selector, controller.signal);
    return {
      version: 1,
      target: url.href,
      finalUrl: page.url,
      checkedAt: new Date().toISOString(),
      durationMs: Date.now() - started,
      findings: [...analyzePage(page), ...dns],
      limitations: [
        "Observational configuration checks, not a penetration test or security certification.",
        "Website, TLS, headers and SEO describe the final URL. DNS describes the original input hostname.",
        "Only server-delivered HTML is parsed. JavaScript is never executed. No crawling, port scans, exploit probes or login attempts.",
        "A failed TLS handshake stops the scan; certificate verification is never disabled.",
        "No SPF include expansion, DMARC organizational-domain fallback, DKIM signature verification, DNSSEC validation or TLS cipher enumeration.",
      ],
    };
  } catch (error) {
    if (error instanceof ScanError) throw error;
    if (controller.signal.aborted)
      throw new ScanError("The scan exceeded its 25 second time limit.");
    const code = (error as NodeJS.ErrnoException).code ?? "";
    if (/CERT|TLS|SSL|SELF_SIGNED/.test(code))
      throw new ScanError(
        "TLS validation failed. Check the certificate chain, hostname and expiry. Verification was not bypassed.",
      );
    throw new ScanError(
      "The website could not be inspected. Check its availability and try again.",
    );
  } finally {
    clearTimeout(timer);
  }
}
