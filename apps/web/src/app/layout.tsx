import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = {
  title: "AgentGuard — Trust nothing. Verify everything.",
  description:
    "Deterministic security scanning for MCP servers and agent skills.",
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
