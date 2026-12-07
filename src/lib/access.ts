import { createHash, timingSafeEqual } from "node:crypto";
export function authorized(
  header: string | null,
  secret = process.env.SCANNER_API_KEY,
): boolean {
  if (
    !secret ||
    secret.length < 32 ||
    !header?.startsWith("Bearer ") ||
    header.length > 1024
  )
    return false;
  const digest = (value: string) => createHash("sha256").update(value).digest();
  return timingSafeEqual(digest(header.slice(7)), digest(secret));
}
// Deliberately process-wide, not keyed by spoofable forwarding headers.
// Multi-instance deployments need an authenticated gateway with shared limits.
export class ScanGate {
  private starts: number[] = [];
  private active = 0;
  acquire(now = Date.now()): (() => void) | null {
    this.starts = this.starts.filter((start) => now - start < 60000);
    if (this.active >= 2 || this.starts.length >= 6) return null;
    this.starts.push(now);
    this.active++;
    let released = false;
    return () => {
      if (!released) {
        this.active--;
        released = true;
      }
    };
  }
}
export const gate = new ScanGate();
export async function readJson(request: Request): Promise<unknown> {
  const reader = request.body?.getReader();
  if (!reader) throw new Error("Empty request");
  const chunks: Uint8Array[] = [];
  let size = 0;
  let timer: ReturnType<typeof setTimeout>;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error("Request timed out")), 5000);
  });
  try {
    while (true) {
      const { done, value } = await Promise.race([reader.read(), deadline]);
      if (done) break;
      size += value.byteLength;
      if (size > 2048) throw new Error("Request too large");
      chunks.push(value);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } finally {
    clearTimeout(timer!);
    void reader.cancel().catch(() => undefined);
  }
}
