import { describe, expect, it, vi } from "vitest";
import {
  isPublicAddress,
  parseTarget,
  validateRedirect,
  validateSelector,
  resolvePublic,
} from "../src/lib/target";
import { Resolver } from "node:dns/promises";

describe("public target boundary", () => {
  it.each([
    "localhost",
    "127.1",
    "0x7f000001",
    "[::1]",
    "https://user:pass@example.com",
    "file:///etc/passwd",
    "https://example.com:8443",
    "https://example.com/a",
    "https://example.com?q=secret",
    "https://example.com#fragment",
    "https://example.com\\@127.0.0.1",
    "https://example.com.",
    "http://2130706433",
    "https://a_b.example.com",
  ])("rejects unsafe input %s", (value) =>
    expect(() => parseTarget(value)).toThrow(),
  );
  it("normalizes valid public DNS names", () =>
    expect(parseTarget("EXAMPLE.com").href).toBe("https://example.com/"));
  it.each([
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "192.0.2.1",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "240.0.0.1",
    "::",
    "::1",
    "fc00::1",
    "fe80::1",
    "ff02::1",
    "2001:db8::1",
    "::ffff:127.0.0.1",
    "::ffff:8.8.8.8",
    "2002:0808:0808::1",
    "64:ff9b::a00:1",
  ])("blocks non-public or transitional address %s", (address) =>
    expect(isPublicAddress(address)).toBe(false),
  );
  it.each(["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])(
    "allows public unicast %s",
    (address) => expect(isPublicAddress(address)).toBe(true),
  );
  it("rejects HTTPS downgrades and private redirect names", () => {
    const from = new URL("https://example.com");
    expect(() => validateRedirect("http://example.com", from)).toThrow();
    expect(() => validateRedirect("https://127.0.0.1/", from)).toThrow();
    expect(() => validateRedirect("https://internal", from)).toThrow();
    expect(validateRedirect("/login", from).href).toBe(
      "https://example.com/login",
    );
  });
  it("rejects selectors that escape the requested DNS name", () => {
    expect(validateSelector("selector1")).toBe("selector1");
    for (const selector of ["x.other", "-x", "x-", "", "x".repeat(64)])
      expect(() => validateSelector(selector)).toThrow();
  });
  it("rejects mixed public/private DNS answers", async () => {
    const v4 = vi
      .spyOn(Resolver.prototype, "resolve4")
      .mockResolvedValue(["8.8.8.8", "10.0.0.1"] as never);
    const v6 = vi
      .spyOn(Resolver.prototype, "resolve6")
      .mockResolvedValue([] as never);
    await expect(resolvePublic("example.com")).rejects.toThrow(
      "public unicast",
    );
    v4.mockRestore();
    v6.mockRestore();
  });
  it("does not continue on a partial DNS timeout", async () => {
    const v4 = vi
      .spyOn(Resolver.prototype, "resolve4")
      .mockResolvedValue(["8.8.8.8"] as never);
    const v6 = vi
      .spyOn(Resolver.prototype, "resolve6")
      .mockRejectedValue(Object.assign(new Error(), { code: "ETIMEOUT" }));
    await expect(resolvePublic("example.com")).rejects.toThrow("safely");
    v4.mockRestore();
    v6.mockRestore();
  });
});
