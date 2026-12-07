import http from "node:http";
import https from "node:https";
import type { TLSSocket } from "node:tls";
import { resolvePublic, validateRedirect, ScanError } from "./target";

export interface TlsEvidence {
  protocol: string | null;
  validTo: string;
  issuer: string;
}
export interface PageEvidence {
  url: string;
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  redirects: number;
  tls?: TlsEvidence;
}
export const MAX_BODY_BYTES = 512 * 1024;
export async function requestPage(
  url: URL,
  signal: AbortSignal,
): Promise<Omit<PageEvidence, "redirects">> {
  signal.throwIfAborted();
  const pinned = await resolvePublic(url.hostname, signal);
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    let evidence: TlsEvidence | undefined;
    const options: https.RequestOptions & { autoSelectFamily: boolean } = {
      method: "GET",
      agent: false,
      autoSelectFamily: false,
      signal,
      maxHeaderSize: 16384,
      // The socket connects to the validated IP. Host and TLS SNI remain the hostname.
      lookup: (_host, _options, callback) =>
        callback(null, pinned.address, pinned.family),
      headers: {
        "User-Agent":
          "OberlandSecurityScanner/0.1 (+self-hosted; passive-posture-check)",
        Accept: "text/html,application/xhtml+xml",
        "Accept-Encoding": "identity",
      },
    };
    const request = (url.protocol === "https:" ? https : http).request(
      url,
      options,
      (response) => {
        const status = response.statusCode ?? 0;
        if ([301, 302, 303, 307, 308].includes(status)) {
          response.destroy();
          resolve({
            url: url.href,
            status,
            headers: response.headers,
            body: "",
            tls: evidence,
          });
          return;
        }
        const encoding = response.headers["content-encoding"];
        if (encoding && encoding !== "identity") {
          response.destroy();
          reject(
            new ScanError(
              "Compressed responses are not supported; the server ignored identity encoding.",
            ),
          );
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_BODY_BYTES) {
            response.destroy(
              new ScanError("Response exceeded the 512 KiB scan limit."),
            );
            return;
          }
          chunks.push(chunk);
        });
        response.on("error", reject);
        response.on("end", () =>
          resolve({
            url: url.href,
            status,
            headers: response.headers,
            body: Buffer.concat(chunks).toString("utf8"),
            tls: evidence,
          }),
        );
      },
    );
    request.on("socket", (socket) => {
      if (url.protocol === "https:")
        (socket as TLSSocket).once("secureConnect", () => {
          const tls = socket as TLSSocket;
          const cert = tls.getPeerCertificate();
          evidence = {
            protocol: tls.getProtocol(),
            validTo: cert.valid_to,
            issuer: String(cert.issuer?.O ?? cert.issuer?.CN ?? "Unknown"),
          };
        });
    });
    request.on("error", reject);
    const timer = setTimeout(
      () =>
        request.destroy(new ScanError("Website request exceeded 8 seconds.")),
      8000,
    );
    request.once("close", () => clearTimeout(timer));
    request.end();
  });
}
export async function fetchPage(
  start: URL,
  signal: AbortSignal,
): Promise<PageEvidence> {
  let url = start;
  for (let redirects = 0; redirects <= 3; redirects++) {
    const page = await requestPage(url, signal);
    if (![301, 302, 303, 307, 308].includes(page.status))
      return { ...page, redirects };
    if (redirects === 3)
      throw new ScanError("The website exceeded the limit of three redirects.");
    if (!page.headers.location)
      throw new ScanError(
        "The website returned a redirect without a destination.",
      );
    url = validateRedirect(page.headers.location, url);
  }
  throw new ScanError("Redirect limit exceeded.");
}
