import app from "./app";
import { prisma } from "./config/db";
import { env } from "./config/env";

async function startServer() {
  if (!env.ACCESS_TOKEN_SECRET) {
    console.warn(
      "[WARN] ACCESS_TOKEN_SECRET is not set. Auth endpoints require a secret in server/.env.",
    );
  }

  try {
    await prisma.$connect();
    console.log("PostgreSQL database connected successfully");

    app.listen(env.PORT, () => {
      console.log(`QuishTrace (FZ-1) server running on http://localhost:${env.PORT}`);
      console.log(`Mock detection mode: ${env.USE_MOCK_DETECTION ? "ON" : "OFF"}`);
    });
  } catch (error) {
    console.error("Database connection failed:", error);
    process.exit(1);
  }
}

startServer();
