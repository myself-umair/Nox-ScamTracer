import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // standalone output enables self-hosting (bot bridge / VPS) with the
  // same image; Vercel deploys from the same config without change
  output: "standalone",
  reactStrictMode: true,
  // the libSQL driver adapter chain ships native bindings (@libsql/client
  // → libsql napi binary) — keep them external so serverless builds bundle
  // the prebuilt binaries instead of transforming them
  serverExternalPackages: ["@libsql/client", "libsql", "@prisma/adapter-libsql"],
};

export default nextConfig;
