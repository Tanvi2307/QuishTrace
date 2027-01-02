import type { NextConfig } from "next";

function resolveApiUrl(): string {
  const raw =
    process.env.NEXT_PUBLIC_API_URL ||
    process.env.NEXT_API_URL ||
    "https://quishtrace.onrender.com/api";
  const cleaned = raw.trim().replace(/\/+$/, "");
  return cleaned.endsWith("/api") ? cleaned : `${cleaned}/api`;
}

const nextConfig: NextConfig = {
  env: {
    NEXT_PUBLIC_API_URL: resolveApiUrl(),
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
