import type { NextConfig } from "next";
const defaultApiOrigin = process.env.NODE_ENV === "development" ? "http://localhost:8000" : "https://web-assessment-workbench-api.onrender.com";
const apiOrigin = (process.env.ASSESSMENT_API_ORIGIN ?? defaultApiOrigin).replace(/\/$/, "");
const config: NextConfig = {
  distDir: ".next-build",
  devIndicators: false,
  async rewrites() {
    return [{ source: "/backend/:path*", destination: `${apiOrigin}/:path*` }];
  },
};
export default config;
