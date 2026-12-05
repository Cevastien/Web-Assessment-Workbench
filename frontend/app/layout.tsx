import type { Metadata } from "next";
import { Inter } from "next/font/google";
import "./style.css";
import "./design-system.css";
import "./signin.css";
import "./theme.css";
export const metadata: Metadata = { title: "Web Assessment Workbench", description: "Evidence-first authorized web security assessment" };
const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });
const themeInitScript = `(function(){try{var choice=localStorage.getItem("web-assessment-theme")||"dark";var media=window.matchMedia("(prefers-color-scheme: dark)");var apply=function(){document.documentElement.dataset.theme=choice==="system"?(media.matches?"dark":"light"):choice};apply();media.addEventListener("change",function(){if(choice==="system")apply()})}catch(_){document.documentElement.dataset.theme="dark"}})();`;

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en" data-theme="dark" className={inter.variable} suppressHydrationWarning>
    <head><script dangerouslySetInnerHTML={{ __html: themeInitScript }} /></head>
    <body>{children}</body>
  </html>;
}
