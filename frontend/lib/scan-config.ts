export type ToolId = "crawler" | "nmap" | "zap" | "sqli" | "dir_bruter";
export type ScanType = "quick" | "standard" | "custom";
export const scanTools: { id: ToolId; name: string; description: string; active?: boolean }[] = [
  { id: "crawler", name: "Website crawler", description: "Discover linked pages" },
  { id: "nmap", name: "Nmap", description: "Check the website’s web ports" },
  { id: "zap", name: "OWASP ZAP", description: "Review HTTP response security" },
  { id: "sqli", name: "SQL injection", description: "Test inputs for SQL injection", active: true },
  { id: "dir_bruter", name: "Dir Bruter", description: "Discover common paths · up to 40 requests", active: true },
];
export const scanPresets: { id: ScanType; name: string; description: string; tools: ToolId[]; depth: number; children: number }[] = [
  { id: "quick", name: "Quick", description: "Crawl + passive checks", tools: ["crawler", "zap"], depth: 1, children: 5 },
  { id: "standard", name: "Standard", description: "All five tools", tools: ["crawler", "nmap", "zap", "sqli", "dir_bruter"], depth: 2, children: 10 },
  { id: "custom", name: "Custom", description: "Choose your checks", tools: ["crawler", "nmap", "zap", "sqli", "dir_bruter"], depth: 2, children: 10 },
];
export type ScanSetup = { url: string; type: ScanType; tools: ToolId[]; depth: number; children: number; excluded: string[] };
export function normalizeScanUrl(value: string) {
  const text = value.trim();
  const url = new URL(/^https?:\/\//i.test(text) ? text : `https://${text}`);
  if (!text || !["https:", "http:"].includes(url.protocol) || !url.hostname.includes(".") && url.hostname !== "juice-shop" || url.username || url.password) {
    throw new Error("Enter a valid HTTP or HTTPS website URL without credentials.");
  }
  url.hash = "";
  return url.href;
}
export function toggleScanTool(selected: ToolId[], tool: ToolId): ToolId[] {
  const next = new Set(selected);
  if (tool === "crawler") return selected;
  if (next.has(tool)) { next.delete(tool); if (tool === "zap") next.delete("sqli"); }
  else { next.add(tool); if (tool === "sqli") next.add("zap"); }
  next.add("crawler");
  return scanTools.filter(tool => next.has(tool.id)).map(tool => tool.id);
}
