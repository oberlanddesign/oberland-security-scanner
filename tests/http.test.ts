import { beforeEach, expect, it, vi } from "vitest";
import { EventEmitter } from "node:events";
const mocks = vi.hoisted(() => ({ request: vi.fn(), resolve: vi.fn() }));
vi.mock("node:http", () => ({ default: { request: mocks.request } }));
vi.mock("node:https", () => ({ default: { request: mocks.request } }));
vi.mock("../src/lib/target", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/lib/target")>()),
  resolvePublic: mocks.resolve,
}));
import { fetchPage, MAX_BODY_BYTES, requestPage } from "../src/lib/http";
let replies: {
  status?: number;
  headers?: Record<string, string>;
  body?: string;
}[];
let requests: { url: URL; options: Record<string, unknown> }[];
beforeEach(() => {
  mocks.resolve
    .mockReset()
    .mockResolvedValue({ address: "8.8.8.8", family: 4 });
  replies = [];
  requests = [];
  mocks.request.mockReset().mockImplementation((url, options, callback) => {
    requests.push({ url, options });
    const request = new EventEmitter() as EventEmitter & {
      end: () => void;
      destroy: (error?: Error) => void;
    };
    request.destroy = (error) => {
      if (error) request.emit("error", error);
      request.emit("close");
    };
    request.end = () =>
      queueMicrotask(() => {
        const reply = replies.shift() ?? {};
        const response = new EventEmitter() as EventEmitter & {
          statusCode: number;
          headers: Record<string, string>;
          destroy: (error?: Error) => void;
        };
        response.statusCode = reply.status ?? 200;
        response.headers = reply.headers ?? { "content-type": "text/html" };
        response.destroy = (error) => {
          if (error) response.emit("error", error);
          request.emit("close");
        };
        callback(response);
        if (reply.body) response.emit("data", Buffer.from(reply.body));
        response.emit("end");
        request.emit("close");
      });
    return request;
  });
});
it("pins the validated address and keeps normal TLS validation", async () => {
  await requestPage(
    new URL("https://example.com"),
    new AbortController().signal,
  );
  expect(mocks.resolve).toHaveBeenCalledWith(
    "example.com",
    expect.any(AbortSignal),
  );
  const options = requests[0].options;
  expect(options.agent).toBe(false);
  expect(options.autoSelectFamily).toBe(false);
  expect(options).not.toHaveProperty("rejectUnauthorized", false);
  expect(options).not.toHaveProperty("checkServerIdentity");
  const callback = vi.fn();
  (options.lookup as Function)("example.com", {}, callback);
  expect(callback).toHaveBeenCalledWith(null, "8.8.8.8", 4);
});
it("does not open a socket for a blocked DNS result", async () => {
  mocks.resolve.mockRejectedValue(new Error("blocked"));
  await expect(
    requestPage(new URL("https://example.com"), new AbortController().signal),
  ).rejects.toThrow("blocked");
  expect(mocks.request).not.toHaveBeenCalled();
});
it("validates DNS again on each redirect", async () => {
  replies.push(
    { status: 302, headers: { location: "https://other.example/" } },
    {},
  );
  await fetchPage(new URL("https://example.com"), new AbortController().signal);
  expect(mocks.resolve.mock.calls.map((call) => call[0])).toEqual([
    "example.com",
    "other.example",
  ]);
});
it("blocks private DNS on a redirect before the second socket", async () => {
  replies.push({
    status: 302,
    headers: { location: "https://internal.example/" },
  });
  mocks.resolve
    .mockResolvedValueOnce({ address: "8.8.8.8", family: 4 })
    .mockRejectedValueOnce(new Error("blocked"));
  await expect(
    fetchPage(new URL("https://example.com"), new AbortController().signal),
  ).rejects.toThrow("blocked");
  expect(mocks.request).toHaveBeenCalledTimes(1);
});
it("caps redirect chains at four requests", async () => {
  replies = Array.from({ length: 5 }, () => ({
    status: 302,
    headers: { location: "/next" },
  }));
  await expect(
    fetchPage(new URL("https://example.com"), new AbortController().signal),
  ).rejects.toThrow("three redirects");
  expect(mocks.request).toHaveBeenCalledTimes(4);
});
it("rejects oversized and unexpectedly compressed bodies", async () => {
  replies.push({ body: "x".repeat(MAX_BODY_BYTES + 1) });
  await expect(
    requestPage(new URL("https://example.com"), new AbortController().signal),
  ).rejects.toThrow("512 KiB");
  replies.push({ headers: { "content-encoding": "gzip" } });
  await expect(
    requestPage(new URL("https://example.com"), new AbortController().signal),
  ).rejects.toThrow("Compressed");
});
it("opens no socket after cancellation", async () => {
  const controller = new AbortController();
  controller.abort();
  await expect(
    requestPage(new URL("https://example.com"), controller.signal),
  ).rejects.toThrow();
  expect(mocks.request).not.toHaveBeenCalled();
});
