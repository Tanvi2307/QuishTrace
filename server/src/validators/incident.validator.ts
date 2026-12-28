import { z } from "zod";

export const incidentStatusEnum = z.enum([
  "OPEN",
  "INVESTIGATING",
  "RESOLVED",
  "FALSE_POSITIVE",
]);

export const severityEnum = z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);

export const urlVerdictEnum = z.enum([
  "UNKNOWN",
  "BENIGN",
  "SUSPICIOUS",
  "MALICIOUS",
]);

export const updateIncidentSchema = z.object({
  status: incidentStatusEnum.optional(),
  severity: severityEnum.optional(),
  analystNotes: z.string().max(4000).optional().nullable(),
});

export const toggleActionSchema = z.object({
  isCompleted: z.boolean(),
});

export const createIncidentSchema = z.object({
  title: z.string().trim().min(3).max(200),
  summary: z.string().trim().min(5).max(3000),
  userId: z.string().trim().min(1).max(80),
  severity: severityEnum.default("MEDIUM"),
  riskScore: z.number().int().min(0).max(100).optional(),
  source: z.enum(["MOCK", "ML"]).default("ML"),
  emailIds: z.array(z.number().int().positive()).default([]),
  urlIds: z.array(z.number().int().positive()).default([]),
  authLogEventIds: z.array(z.string().trim().min(1)).default([]),
  recommendedActions: z
    .array(
      z.object({
        title: z.string().trim().min(2).max(160),
        detail: z.string().trim().min(2).max(1000),
        priority: z.enum(["LOW", "MEDIUM", "HIGH"]).default("MEDIUM"),
      }),
    )
    .default([]),
});

export const mlUrlResultSchema = z.object({
  eventId: z.string().trim().min(1).max(120).optional(),
  emailCode: z.string().trim().min(1).max(80).optional(),
  rawUrl: z.string().url("rawUrl must be a valid URL"),
  finalUrl: z.string().url("finalUrl must be a valid URL").optional(),
  redirectChain: z.array(z.string().url()).default([]),
  verdict: urlVerdictEnum,
  confidence: z.number().min(0).max(1).optional(),
  riskReasons: z.array(z.string().max(300)).default([]),
  modelVersion: z.string().trim().max(80).optional(),
});

export const mlAuthAnomalySchema = z.object({
  eventId: z.string().trim().min(1).max(120).optional(),
  results: z
    .array(
      z.object({
        authEventId: z.string().trim().min(1),
        isFlagged: z.boolean(),
        flagType: z.string().trim().max(80).optional().nullable(),
        flagScore: z.number().min(0).max(1).optional().nullable(),
        modelVersion: z.string().trim().max(80).optional(),
      }),
    )
    .min(1)
    .max(500),
});

export const authLogsJsonUploadSchema = z.object({
  events: z
    .array(
      z.object({
        event_id: z.string().trim().min(1),
        timestamp_utc: z.string().trim().min(1),
        user_id: z.string().trim().min(1),
        event_type: z.string().trim().min(1),
        city: z.string().trim().min(1),
        country: z.string().trim().min(1),
        lat: z.number(),
        lon: z.number(),
        ip: z.string().trim().min(1),
        device_id: z.string().trim().min(1),
      }),
    )
    .min(1)
    .max(5000),
});
