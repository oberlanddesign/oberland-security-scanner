import { Resolver } from "node:dns/promises";
import type { Finding } from "./types";

export interface DnsAnswer {
  records: string[];
  absent: boolean;
  error?: string;
}
export function analyzeMailRecord(
  kind: "SPF" | "DMARC" | "DKIM",
  answer: DnsAnswer,
): Finding {
  const base = {
    id: kind.toLowerCase(),
    category: "DNS" as const,
    title: kind,
  };
  if (answer.error)
    return {
      ...base,
      status: "unknown",
      detail: `Lookup incomplete (${answer.error}). No absence or validity conclusion can be drawn.`,
    };
  const matching = answer.records.filter((record) =>
    kind === "SPF"
      ? /^v=spf1(?:\s|$)/i.test(record)
      : kind === "DMARC"
        ? /^v=DMARC1\s*;/i.test(record)
        : /(?:^|;)\s*p\s*=/i.test(record),
  );
  if (!matching.length)
    return {
      ...base,
      status: kind === "DKIM" ? "info" : "warn",
      detail:
        kind === "DKIM"
          ? "No key record found at the supplied selector. Other selectors were not checked."
          : `No ${kind} record observed at this exact hostname. Organizational-domain fallback is not evaluated.`,
    };
  if (matching.length > 1)
    return {
      ...base,
      status: "warn",
      detail: `Multiple ${kind} records found at this name; check for invalid or ambiguous configuration.`,
    };
  const record = matching[0];
  const tags = Object.fromEntries(
    record
      .split(";")
      .map((tag) => tag.trim().split(/=(.*)/s).slice(0, 2))
      .filter((tag) => tag.length === 2)
      .map(([k, v]) => [k.toLowerCase(), v.trim()]),
  );
  const weak =
    kind === "SPF"
      ? /(?:^|\s)[+?]all(?:\s|$)/i.test(record) ||
        /(?:^|\s)all(?:\s|$)/i.test(record)
      : kind === "DMARC"
        ? !["quarantine", "reject"].includes(tags.p?.toLowerCase()) ||
          ("pct" in tags && tags.pct !== "100")
        : !tags.p;
  return {
    ...base,
    status: weak ? "warn" : "info",
    detail: `${record.slice(0, 1200)}. ${weak ? "Policy is permissive, partial, missing or the key is revoked." : "Record observed; full policy syntax, DNS dependencies and email delivery are not validated."}`,
    recommendation:
      "Verify the complete configuration with your email provider before changing it.",
  };
}
export async function inspectDns(
  host: string,
  selector: string | undefined,
  signal: AbortSignal,
): Promise<Finding[]> {
  const resolver = new Resolver({ timeout: 2000, tries: 1 });
  const cancel = () => resolver.cancel();
  signal.addEventListener("abort", cancel, { once: true });
  async function query(
    name: string,
    type: "TXT" | "MX" | "NS" | "CAA",
  ): Promise<DnsAnswer> {
    try {
      signal.throwIfAborted();
      const result = await (type === "TXT"
        ? resolver.resolveTxt(name)
        : type === "MX"
          ? resolver.resolveMx(name)
          : type === "NS"
            ? resolver.resolveNs(name)
            : resolver.resolveCaa(name));
      const records = result.map((record) =>
        Array.isArray(record)
          ? record.join("")
          : typeof record === "string"
            ? record
            : JSON.stringify(record),
      );
      return { records, absent: false };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "LOOKUP_FAILED";
      return ["ENODATA", "ENOTFOUND"].includes(code)
        ? { records: [], absent: true }
        : { records: [], absent: false, error: code };
    }
  }
  try {
    const [spf, dmarc, dkim, mx, ns, caa] = await Promise.all([
      query(host, "TXT"),
      query(`_dmarc.${host}`, "TXT"),
      selector
        ? query(`${selector}._domainkey.${host}`, "TXT")
        : Promise.resolve(undefined),
      query(host, "MX"),
      query(host, "NS"),
      query(host, "CAA"),
    ]);
    return [
      analyzeMailRecord("SPF", spf),
      analyzeMailRecord("DMARC", dmarc),
      dkim
        ? analyzeMailRecord("DKIM", dkim)
        : {
            id: "dkim",
            category: "DNS",
            title: "DKIM",
            status: "unknown",
            detail:
              "Not checked: provide the selector used by your email provider. Selectors are never guessed.",
          },
      ...(
        [
          ["MX", mx],
          ["NS", ns],
          ["CAA", caa],
        ] as const
      ).map(
        ([type, answer]): Finding => ({
          id: type.toLowerCase(),
          category: "DNS",
          title: `${type} records`,
          status: answer.error ? "unknown" : "info",
          detail: answer.error
            ? `Lookup incomplete (${answer.error}).`
            : answer.records.join("\n").slice(0, 2000) ||
              `No ${type} records observed at ${host}. Absence is not automatically a security defect; inheritance and parent records are not checked.`,
        }),
      ),
    ];
  } finally {
    signal.removeEventListener("abort", cancel);
  }
}
