import { expect, it } from "vitest";
import { authorized, readJson, ScanGate } from "../src/lib/access";
it("fails closed without a sufficiently long secret", () => {
  expect(authorized("Bearer short", "")).toBe(false);
  expect(authorized("Bearer short", "short")).toBe(false);
  const secret = "a".repeat(32);
  expect(authorized(`Bearer ${secret}`, secret)).toBe(true);
  expect(authorized(`Bearer ${"b".repeat(32)}`, secret)).toBe(false);
  expect(authorized(secret, secret)).toBe(false);
});
it("bounds concurrency and does not let double release bypass limits", () => {
  const gate = new ScanGate();
  const first = gate.acquire(0)!;
  const second = gate.acquire(0)!;
  expect(gate.acquire(0)).toBe(null);
  first();
  first();
  expect(gate.acquire(1)).toBeTypeOf("function");
  expect(gate.acquire(1)).toBe(null);
  second();
});
it("bounds starts and reopens after the rolling minute", () => {
  const gate = new ScanGate();
  for (let i = 0; i < 6; i++) gate.acquire(0)!();
  expect(gate.acquire(59999)).toBe(null);
  expect(gate.acquire(60000)).toBeTypeOf("function");
});
it("caps body bytes even without Content-Length", async () => {
  const request = new Request("http://localhost/api/scan", {
    method: "POST",
    body: JSON.stringify({ target: "x".repeat(3000) }),
  });
  await expect(readJson(request)).rejects.toThrow();
});
