import type { Metadata } from "next";
import { Inter } from "next/font/google";
import "./globals.css";
import { AppearanceProvider } from "@/components/appearance";

export const metadata: Metadata = { title: "Pentest Workbench", description: "Evidence-first authorized web security assessment" };
const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en" data-theme="light" suppressHydrationWarning className={inter.variable}>
    <head><script dangerouslySetInnerHTML={{__html:"try{document.documentElement.dataset.theme=localStorage.getItem('pentest-appearance')==='dark'?'dark':'light'}catch(e){}"}} /></head>
    <body><AppearanceProvider>{children}</AppearanceProvider></body>
  </html>;
}
