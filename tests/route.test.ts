import { afterEach, beforeEach, expect, it, vi } from "vitest";
vi.mock("../src/lib/scanner", () => ({
  scan: vi.fn().mockResolvedValue({ version: 1, findings: [] }),
}));
import { POST } from "../src/app/api/scan/route";
import { scan } from "../src/lib/scanner";
const secret = "s".repeat(32);
function request(
  body: unknown = { target: "example.com", authorized: true },
  headers: Record<string, string> = {},
) {
  return new Request("http://localhost:3000/api/scan", {
    method: "POST",
    headers: {
      authorization: `Bearer ${secret}`,
      "content-type": "application/json",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}
beforeEach(() => {
  vi.stubEnv("SCANNER_API_KEY", secret);
  vi.clearAllMocks();
});
afterEach(() => vi.unstubAllEnvs());
it("disables scanning with missing server configuration", async () => {
  vi.stubEnv("SCANNER_API_KEY", "");
  expect((await POST(request())).status).toBe(503);
  expect(scan).not.toHaveBeenCalled();
});
it("rejects unauthenticated callers before scanning", async () => {
  expect(
    (await POST(request(undefined, { authorization: "Bearer wrong" }))).status,
  ).toBe(401);
  expect(scan).not.toHaveBeenCalled();
});
it("rejects foreign browser origins", async () => {
  expect(
    (await POST(request(undefined, { origin: "https://evil.example" }))).status,
  ).toBe(403);
  expect(scan).not.toHaveBeenCalled();
});
it("requires the authorization acknowledgement and a strict schema", async () => {
  expect((await POST(request({ target: "example.com" }))).status).toBe(400);
  expect(
    (
      await POST(
        request({ target: "example.com", authorized: true, internal: true }),
      )
    ).status,
  ).toBe(400);
  expect(scan).not.toHaveBeenCalled();
});
it("returns non-cacheable results for authorized calls", async () => {
  const response = await POST(request());
  expect(response.status).toBe(200);
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(scan).toHaveBeenCalledWith("example.com", undefined);
});

it("accepts the real Host when Next normalizes the internal URL", async () => {
  expect(
    (
      await POST(
        request(undefined, {
          host: "127.0.0.1:3000",
          origin: "http://127.0.0.1:3000",
        }),
      )
    ).status,
  ).toBe(200);
});
it("uses an explicit operator origin behind a TLS proxy, never forwarded headers", async () => {
  vi.stubEnv("SCANNER_ORIGIN", "https://scanner.example");
  expect(
    (await POST(request(undefined, { origin: "https://scanner.example" })))
      .status,
  ).toBe(200);
  expect(
    (
      await POST(
        request(undefined, {
          origin: "https://evil.example",
          "x-forwarded-host": "evil.example",
        }),
      )
    ).status,
  ).toBe(403);
});
