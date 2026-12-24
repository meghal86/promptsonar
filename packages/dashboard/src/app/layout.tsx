import type { Metadata } from "next";
import "./globals.css";

const title = "PromptSonar: check an AI agent skill before you install it";
const description = "Paste a prompt, a SKILL.md or a GitHub link and see whether it can reach your shell, credentials or the network. Free, open source, no account.";

export const metadata: Metadata = {
  metadataBase: new URL("https://promptsonar.vercel.app"),
  title: { default: title, template: "%s | PromptSonar" },
  description,
  openGraph: { title, description, url: "/", siteName: "PromptSonar", type: "website", images: [{ url: "/og.png", width: 1200, height: 630, alt: "PromptSonar blocking a malicious agent skill" }] },
  twitter: { card: "summary_large_image", title, description, images: ["/og.png"] },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
