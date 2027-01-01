import type { NextFunction, Request, Response } from "express";
import { prisma } from "../config/db";
import { generateEventId } from "../utils/hash";
import {
  createIncidentSchema,
  mlAuthAnomalySchema,
  mlUrlResultSchema,
} from "../validators/incident.validator";
import { createIncidentFromSignals } from "../services/incident.service";
import {
  getDashboardSummary,
  getIntegrationStatus,
} from "../services/dashboard.service";

export async function dashboardSummaryController(
  _req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const data = await getDashboardSummary();
    return res.status(200).json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}

export async function integrationStatusController(
  _req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const data = await getIntegrationStatus();
    return res.status(200).json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}

export async function submitMlUrlResultController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const validated = mlUrlResultSchema.parse(req.body);
    const eventId = validated.eventId || generateEventId();

    const email = validated.emailCode
      ? await prisma.emailEvidence.findUnique({
          where: { emailCode: validated.emailCode },
          select: { id: true },
        })
      : null;

    const existingEvent = await prisma.mlWebhookEvent.findUnique({
      where: { eventId },
      select: { id: true, payload: true },
    });
    if (existingEvent) {
      const existingUrl = await prisma.urlEvidence.findFirst({
        where: {
          emailId: email?.id ?? null,
          rawUrl: validated.rawUrl,
          source: "ML",
        },
        orderBy: { id: "desc" },
      });
      if (existingUrl) {
        return res.status(200).json({
          success: true,
          message: "Duplicate ML URL verdict ignored (already processed)",
          data: existingUrl,
          duplicate: true,
        });
      }
    }

    const record = await prisma.$transaction(async (tx) => {
      await tx.mlWebhookEvent.upsert({
        where: { eventId },
        update: {},
        create: {
          eventId,
          eventType: "URL_VERDICT",
          signatureValid: true,
          status: "PROCESSED",
          payload: validated as any,
        },
      });

      return tx.urlEvidence.create({
        data: {
          emailId: email?.id ?? null,
          rawUrl: validated.rawUrl,
          finalUrl: validated.finalUrl ?? validated.rawUrl,
          redirectChain:
            validated.redirectChain.length > 0
              ? validated.redirectChain
              : [validated.rawUrl],
          verdict: validated.verdict,
          confidence: validated.confidence ?? null,
          riskReasons: validated.riskReasons,
          source: "ML",
          modelVersion: validated.modelVersion ?? "external-ml",
        },
      });
    });

    return res.status(201).json({
      success: true,
      message: "ML URL verdict ingested",
      data: record,
    });
  } catch (error) {
    return next(error);
  }
}

export async function submitMlAuthAnomaliesController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const validated = mlAuthAnomalySchema.parse(req.body);
    const eventId = validated.eventId || generateEventId();

    let updatedCount = 0;

    await prisma.$transaction(
      async (tx) => {
        await tx.mlWebhookEvent.upsert({
          where: { eventId },
          update: {},
          create: {
            eventId,
            eventType: "AUTH_ANOMALY_BATCH",
            signatureValid: true,
            status: "PROCESSED",
            payload: { count: validated.results.length, eventId },
          },
        });

        for (const item of validated.results) {
          const resUpdate = await tx.authLog.updateMany({
            where: { eventId: item.authEventId },
            data: {
              isFlagged: item.isFlagged,
              flagType: item.flagType ?? null,
              flagScore: item.flagScore ?? null,
              flagSource: "ML",
              modelVersion: item.modelVersion ?? "external-ml",
            },
          });
          updatedCount += resUpdate.count;
        }
      },
      { maxWait: 10000, timeout: 60000 },
    );

    return res.status(200).json({
      success: true,
      message: `Updated ${updatedCount} authentication log event(s) with ML results.`,
      data: { updatedCount, receivedCount: validated.results.length },
    });
  } catch (error) {
    return next(error);
  }
}

export async function submitMlIncidentController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const validated = createIncidentSchema.parse({ ...req.body, source: "ML" });
    const eventId =
      typeof req.body?.eventId === "string" && req.body.eventId.trim()
        ? req.body.eventId.trim()
        : generateEventId();

    // Idempotent check: skip duplicate ML webhook processing for same eventId
    const existingEvent = await prisma.mlWebhookEvent.findUnique({
      where: { eventId },
      select: { id: true, payload: true },
    });
    if (existingEvent) {
      return res.status(200).json({
        success: true,
        message: "Duplicate ML incident webhook ignored (already processed)",
        data: existingEvent.payload,
        duplicate: true,
      });
    }

    await prisma.mlWebhookEvent.create({
      data: {
        eventId,
        eventType: "CORRELATED_INCIDENT",
        signatureValid: true,
        status: "PROCESSED",
        payload: validated as any,
      },
    });

    const incident = await createIncidentFromSignals(validated);

    return res.status(201).json({
      success: true,
      message: "ML correlated incident created",
      data: incident,
    });
  } catch (error) {
    return next(error);
  }
}
