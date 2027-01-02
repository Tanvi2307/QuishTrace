import express from "express";
import cors from "cors";
import helmet from "helmet";
import { prisma } from "./config/db";
import { env } from "./config/env";
import { errorHandler } from "./middlewares/error.middleware";
import { apiRateLimiter } from "./middlewares/rateLimit.middleware";
import authRoutes from "./routes/auth.routes";
import emailRoutes from "./routes/email.routes";
import authLogRoutes from "./routes/authLog.routes";
import incidentRoutes from "./routes/incident.routes";
import integrationRoutes from "./routes/integration.routes";
import type { AuthRequest } from "./schemas/auth.schema";

const app = express();

// Required behind Render/Cloudflare reverse proxy so express-rate-limit reads client IPs accurately
app.set("trust proxy", 1);

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
  }),
);

const defaultOrigins = [
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "https://quish-trace.vercel.app",
];
const envOrigins = env.CORS_ORIGIN.split(",")
  .map((origin) => {
    const trimmed = origin.trim().replace(/\/+$/, "");
    if (!trimmed || trimmed === "*") return trimmed;
    try {
      return new URL(trimmed).origin;
    } catch {
      return trimmed;
    }
  })
  .filter(Boolean);
const allowedOrigins = Array.from(new Set([...defaultOrigins, ...envOrigins]));
const vercelPreviewRegex =
  /^https:\/\/quish-trace(-[a-z0-9-]+)?\.vercel\.app$/i;

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin) return callback(null, true);
      const normalized = origin.replace(/\/+$/, "");
      if (
        env.CORS_ORIGIN.trim() === "*" ||
        allowedOrigins.includes(normalized) ||
        vercelPreviewRegex.test(normalized)
      ) {
        return callback(null, true);
      }
      console.log("[CORS] Blocked origin:", normalized, "Allowed:", allowedOrigins);
      return callback(null, false);
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "x-ml-signature"],
  }),
);

// Preserve raw body for HMAC-SHA256 ML webhook signature verification
app.use(
  express.json({
    limit: "10mb",
    verify: (req, _res, buf) => {
      (req as AuthRequest).rawBody = buf.toString("utf8");
    },
  }),
);
app.use(express.urlencoded({ extended: true }));

// Global rate limit for API traffic
app.use("/api", apiRateLimiter);

// Safe request logger (redacts sensitive keys)
app.use((req, res, next) => {
  const start = Date.now();
  res.on("finish", () => {
    console.log(
      `[RES] ${req.method} ${req.originalUrl} ${res.statusCode} (${Date.now() - start}ms)`,
    );
  });
  next();
});

// Routes
app.use("/api/auth", authRoutes);
app.use("/api/emails", emailRoutes);
app.use("/api/auth-logs", authLogRoutes);
app.use("/api/incidents", incidentRoutes);
app.use("/api", integrationRoutes);

// Health checks
app.get("/", (_req, res) => {
  res.status(200).json({
    success: true,
    message: "QuishTrace (FZ-1) PERN API is running",
    mockMode: env.USE_MOCK_DETECTION,
  });
});

app.get("/api/health", async (_req, res) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    res.status(200).json({
      success: true,
      message: "API and PostgreSQL database are healthy",
      mockMode: env.USE_MOCK_DETECTION,
    });
  } catch {
    res.status(503).json({
      success: false,
      message: "Database connection unavailable",
    });
  }
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: `Cannot ${req.method} ${req.originalUrl}`,
  });
});

// Centralized error handler
app.use(errorHandler);

export default app;
