import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = {
  title: "Oberland Security Scanner",
  description:
    "Self-hosted public website posture checks for TLS, security headers, DNS and SEO.",
  icons: { icon: "/icon.svg" },
  robots: { index: false, follow: false },
};
export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
