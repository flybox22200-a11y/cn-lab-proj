import type { NextConfig } from "next";
const config: NextConfig = { poweredByHeader: false, ...(process.env.TRAFFICLENS_EXPORT === "1" ? {output: "export" as const, trailingSlash: true} : {}) };
export default config;
