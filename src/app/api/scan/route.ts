import { authorized, gate, readJson } from "../../../lib/access";
import { scan } from "../../../lib/scanner";
import { ScanError } from "../../../lib/target";
export const runtime = "nodejs";
export const dynamic = "force-dynamic";
const json = (body: unknown, status = 200) =>
  Response.json(body, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
export async function POST(request: Request) {
  if (!process.env.SCANNER_API_KEY || process.env.SCANNER_API_KEY.length < 32)
    return json(
      {
        error:
          "Scanning is disabled. Configure SCANNER_API_KEY with at least 32 characters on the server.",
      },
      503,
    );
  if (!authorized(request.headers.get("authorization")))
    return json(
      {
        error:
          "Access denied. Enter the scanner access key supplied by the operator.",
      },
      401,
    );
  const origin = request.headers.get("origin");
  const internalUrl = new URL(request.url);
  const expectedOrigin =
    process.env.SCANNER_ORIGIN ||
    `${internalUrl.protocol}//${request.headers.get("host") ?? internalUrl.host}`;
  if (origin && origin !== expectedOrigin)
    return json({ error: "Cross-origin scans are not allowed." }, 403);
  if (
    request.headers.get("content-type")?.split(";")[0].trim() !==
    "application/json"
  )
    return json({ error: "Use application/json." }, 415);
  let body: unknown;
  try {
    body = await readJson(request);
  } catch {
    return json(
      { error: "Send a valid JSON request no larger than 2 KiB." },
      400,
    );
  }
  if (!body || typeof body !== "object" || Array.isArray(body))
    return json({ error: "Invalid scan request." }, 400);
  const value = body as Record<string, unknown>;
  if (
    typeof value.target !== "string" ||
    value.target.length > 253 ||
    (value.selector !== undefined &&
      (typeof value.selector !== "string" || value.selector.length > 63)) ||
    value.authorized !== true ||
    Object.keys(value).some(
      (key) => !["target", "selector", "authorized"].includes(key),
    )
  )
    return json(
      {
        error:
          "Provide a target, an optional DKIM selector and explicit authorization to inspect the domain.",
      },
      400,
    );
  const release = gate.acquire();
  if (!release)
    return json(
      {
        error:
          "Scanner is busy or its six scans per minute limit was reached. Wait a minute and try again.",
      },
      429,
    );
  try {
    return json(
      await scan(value.target.trim(), value.selector as string | undefined),
    );
  } catch (error) {
    return json(
      {
        error:
          error instanceof ScanError
            ? error.message
            : "The scan failed. Please try again.",
      },
      422,
    );
  } finally {
    release();
  }
}
