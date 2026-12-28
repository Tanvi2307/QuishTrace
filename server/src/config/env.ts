import "dotenv/config";
import path from "path";

const serverRoot = path.resolve(import.meta.dir, "../..");

export const env = {
  PORT: Number(process.env.PORT) || 5001,
  NODE_ENV: process.env.NODE_ENV || "development",
  CORS_ORIGIN: process.env.CORS_ORIGIN || "http://localhost:3000",
  DATABASE_URL: process.env.DATABASE_URL || "",
  ACCESS_TOKEN_SECRET: process.env.ACCESS_TOKEN_SECRET || "",
  ACCESS_TOKEN_EXPIRES_IN: process.env.ACCESS_TOKEN_EXPIRES_IN || "2h",
  ML_WEBHOOK_SECRET: process.env.ML_WEBHOOK_SECRET || "",
  UPLOAD_DIR: path.resolve(
    serverRoot,
    process.env.UPLOAD_DIR || "./storage/uploads",
  ),
  SAMPLE_DATA_DIR: path.resolve(
    serverRoot,
    process.env.SAMPLE_DATA_DIR || "../data/samples",
  ),
  USE_MOCK_DETECTION:
    (process.env.USE_MOCK_DETECTION || "true").toLowerCase() !== "false",
  ADMIN_EMAIL: process.env.ADMIN_EMAIL || "analyst@quishtrace.local",
  ADMIN_PASSWORD: process.env.ADMIN_PASSWORD || "",
};
