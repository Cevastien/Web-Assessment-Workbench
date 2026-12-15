import type { Metadata } from "next";
import { Inter } from "next/font/google";
import "./globals.css";

export const metadata: Metadata = { title: "Pentest Workbench", description: "Evidence-first authorized web security assessment" };
const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en" data-theme="light" className={inter.variable}>
    <body>{children}</body>
  </html>;
}
