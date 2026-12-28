import crypto from "crypto";

export function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export function hashBuffer(buffer: Buffer | string): string {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

export function generateShortCode(prefix: string): string {
  const token = crypto.randomBytes(4).toString("hex").toUpperCase();
  return `${prefix}-${token}`;
}

export function generateEventId(): string {
  return crypto.randomUUID();
}
