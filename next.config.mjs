/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  // pdfmake (report PDF export) reads its fonts from node_modules at runtime, so it is not bundled
  // and its font files are copied into the standalone build.
  serverExternalPackages: ["pdfmake", "nodemailer"],
  outputFileTracingIncludes: {
    "/api/reports/archive/[id]/download": ["./node_modules/pdfmake/fonts/Roboto/*.ttf"]
  },
  experimental: {
    optimizePackageImports: ["lucide-react", "recharts"]
  }
};

export default nextConfig;
