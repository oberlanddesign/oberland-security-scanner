export type Status = "pass" | "warn" | "info" | "unknown";
export type Category = "Website" | "TLS" | "Headers" | "DNS" | "SEO";
export interface Finding {
  id: string;
  category: Category;
  title: string;
  status: Status;
  detail: string;
  recommendation?: string;
}
export interface ScanReport {
  version: 1;
  target: string;
  finalUrl: string;
  checkedAt: string;
  durationMs: number;
  findings: Finding[];
  limitations: string[];
}
