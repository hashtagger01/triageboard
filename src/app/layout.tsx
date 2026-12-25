import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "TriageBoard | Security Incident & Vulnerability Workspace",
  description:
    "Full-stack Next.js and TypeScript workspace for triaging SOC alerts, AppSec findings, and remediation workflows.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
