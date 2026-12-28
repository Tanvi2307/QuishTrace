import jwt from "jsonwebtoken";
import type { SignOptions } from "jsonwebtoken";
import type { NextFunction, Response } from "express";
import type { AuthRequest, Payload } from "../schemas/auth.schema";
import { prisma } from "../config/db";
import { env } from "../config/env";
import { hashToken } from "../utils/hash";
import { verifyWebhookSignature } from "../utils/webhookSignature";

export function generateAccessToken(payload: Payload): string {
  if (!env.ACCESS_TOKEN_SECRET) {
    throw new Error("ACCESS_TOKEN_SECRET is not defined");
  }

  const options: SignOptions = {
    expiresIn: env.ACCESS_TOKEN_EXPIRES_IN as SignOptions["expiresIn"],
  };

  return jwt.sign(payload, env.ACCESS_TOKEN_SECRET, options);
}

export async function verifyToken(
  req: AuthRequest,
  res: Response,
  next: NextFunction,
) {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        success: false,
        message: "Authorization header missing",
      });
    }

    const [scheme, token] = authHeader.split(" ");

    if (scheme !== "Bearer" || !token) {
      return res.status(401).json({
        success: false,
        message: "Invalid authorization format",
      });
    }

    const decoded = jwt.verify(token, env.ACCESS_TOKEN_SECRET) as Payload;
    const hashedToken = hashToken(token);

    const user = await prisma.analystUser.findUnique({
      where: { id: decoded.userId },
      select: { accessToken: true, role: true },
    });

    if (!user?.accessToken || user.accessToken !== hashedToken) {
      return res.status(401).json({
        success: false,
        message: "Session expired or invalid token",
      });
    }

    req.user = { ...decoded, role: user.role };
    return next();
  } catch {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired token",
    });
  }
}

/**
 * Allows ML integration webhook calls authenticated via HMAC-SHA256
 * (`x-ml-signature` header over rawBody) OR an authenticated analyst JWT.
 */
export async function verifyMlWebhookOrToken(
  req: AuthRequest,
  res: Response,
  next: NextFunction,
) {
  const signature = req.headers["x-ml-signature"];
  if (typeof signature === "string" && env.ML_WEBHOOK_SECRET) {
    const rawBody = req.rawBody ?? JSON.stringify(req.body ?? {});
    const isValid = verifyWebhookSignature(
      rawBody,
      signature,
      env.ML_WEBHOOK_SECRET,
    );
    if (!isValid) {
      return res.status(401).json({
        success: false,
        message: "Invalid ML webhook HMAC signature",
      });
    }
    return next();
  }

  return verifyToken(req, res, next);
}
