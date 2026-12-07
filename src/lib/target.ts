import ipaddr from "ipaddr.js";
import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";

export class ScanError extends Error {}
export function parseTarget(input: string): URL {
  if (!input || input.length > 253 || /[\s\\\x00-\x1f\x7f]/.test(input))
    throw new ScanError("Enter a public domain or its root HTTP(S) URL.");
  let url: URL;
  try {
    url = new URL(input.includes("://") ? input : `https://${input}`);
  } catch {
    throw new ScanError("The domain or URL is invalid.");
  }
  if (
    !["https:", "http:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.port ||
    url.search ||
    url.hash ||
    url.pathname !== "/"
  )
    throw new ScanError(
      "Use a root HTTP(S) URL without credentials, custom ports, paths, query strings or fragments.",
    );
  const host = url.hostname;
  if (
    isIP(host.replace(/^\[|\]$/g, "")) ||
    !host.includes(".") ||
    host.endsWith(".") ||
    !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(host)
  )
    throw new ScanError(
      "Use a public DNS hostname, not an IP address or local name.",
    );
  return url;
}
export function isPublicAddress(address: string): boolean {
  try {
    return ipaddr.parse(address).range() === "unicast";
  } catch {
    return false;
  }
}
export interface PinnedAddress {
  address: string;
  family: 4 | 6;
}
export async function resolvePublic(
  host: string,
  signal?: AbortSignal,
): Promise<PinnedAddress> {
  signal?.throwIfAborted();
  const resolver = new Resolver({ timeout: 2000, tries: 1 });
  const cancel = () => resolver.cancel();
  signal?.addEventListener("abort", cancel, { once: true });
  let results: PromiseSettledResult<string[]>[];
  try {
    results = await Promise.allSettled([
      resolver.resolve4(host),
      resolver.resolve6(host),
    ]);
  } finally {
    signal?.removeEventListener("abort", cancel);
  }
  signal?.throwIfAborted();
  const addresses: PinnedAddress[] = [];
  for (const [index, result] of results.entries()) {
    if (result.status === "fulfilled")
      for (const address of result.value)
        addresses.push({ address, family: index === 0 ? 4 : 6 });
    else if (
      !["ENODATA", "ENOTFOUND"].includes(
        (result.reason as NodeJS.ErrnoException).code ?? "",
      )
    )
      throw new ScanError(
        "DNS resolution could not be completed safely. Try again later.",
      );
  }
  if (
    !addresses.length ||
    addresses.some(({ address }) => !isPublicAddress(address))
  )
    throw new ScanError(
      "Target blocked: all resolved addresses must be public unicast addresses.",
    );
  return addresses[0];
}
export function validateRedirect(location: string, from: URL): URL {
  let target: URL;
  try {
    target = new URL(location, from);
  } catch {
    throw new ScanError("The website returned an invalid redirect.");
  }
  if (
    !["http:", "https:"].includes(target.protocol) ||
    target.username ||
    target.password ||
    target.port
  )
    throw new ScanError(
      "Redirect blocked: only standard HTTP(S) destinations are allowed.",
    );
  if (from.protocol === "https:" && target.protocol !== "https:")
    throw new ScanError("Redirect blocked: HTTPS downgrade.");
  // Reuse hostname validation while allowing website-controlled redirect paths.
  parseTarget(target.origin);
  target.hash = "";
  if (target.href.length > 2048)
    throw new ScanError("Redirect URL is too long.");
  return target;
}
export function validateSelector(value: string): string {
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(value))
    throw new ScanError(
      "DKIM selector must be one DNS label (letters, digits and hyphens, at most 63 characters).",
    );
  return value;
}
