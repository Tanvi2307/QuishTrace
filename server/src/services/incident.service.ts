import { prisma } from "../config/db";
import { generateShortCode } from "../utils/hash";
import { getDefaultRecommendedActions } from "./detectionAdapter";

export async function listIncidents(params: {
  page: number;
  limit: number;
  status?: string;
  severity?: string;
  search?: string;
}) {
  const where: any = {};
  if (
    params.status &&
    ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].includes(params.status)
  ) {
    where.status = params.status;
  }
  if (
    params.severity &&
    ["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(params.severity)
  ) {
    where.severity = params.severity;
  }
  if (params.search?.trim()) {
    const q = params.search.trim();
    where.OR = [
      { incidentCode: { contains: q, mode: "insensitive" } },
      { title: { contains: q, mode: "insensitive" } },
      { userId: { contains: q, mode: "insensitive" } },
    ];
  }

  const [items, total] = await Promise.all([
    prisma.incident.findMany({
      where,
      orderBy: { createdAt: "desc" },
      skip: (params.page - 1) * params.limit,
      take: params.limit,
      include: {
        _count: { select: { signals: true, actions: true, reports: true } },
      },
    }),
    prisma.incident.count({ where }),
  ]);

  return {
    items,
    pagination: {
      page: params.page,
      limit: params.limit,
      total,
      totalPages: Math.max(1, Math.ceil(total / params.limit)),
    },
  };
}

export async function getIncidentById(id: number) {
  const incident = await prisma.incident.findUnique({
    where: { id },
    include: {
      signals: {
        orderBy: { occurredAt: "asc" },
        include: {
          email: {
            select: {
              id: true,
              emailCode: true,
              sender: true,
              recipient: true,
              subject: true,
              receivedAt: true,
              source: true,
              attachments: {
                select: { id: true, partName: true, contentType: true, qrPayloads: true, qrSource: true },
              },
            },
          },
          url: true,
          authLog: true,
        },
      },
      actions: { orderBy: [{ priority: "asc" }, { id: "asc" }] },
      reports: { orderBy: { generatedAt: "desc" }, take: 5 },
    },
  });

  if (!incident) {
    const error = new Error("Incident not found") as Error & {
      statusCode?: number;
    };
    error.statusCode = 404;
    throw error;
  }

  return incident;
}

export async function createIncidentFromSignals(input: {
  title: string;
  summary: string;
  userId: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  riskScore?: number;
  source: "MOCK" | "ML";
  emailIds: number[];
  urlIds: number[];
  authLogEventIds: string[];
  recommendedActions: Array<{
    title: string;
    detail: string;
    priority: "LOW" | "MEDIUM" | "HIGH";
  }>;
}) {
  const incidentCode = generateShortCode("INC");

  const [emails, urls, authLogs] = await Promise.all([
    input.emailIds.length
      ? prisma.emailEvidence.findMany({ where: { id: { in: input.emailIds } } })
      : Promise.resolve([]),
    input.urlIds.length
      ? prisma.urlEvidence.findMany({ where: { id: { in: input.urlIds } } })
      : Promise.resolve([]),
    input.authLogEventIds.length
      ? prisma.authLog.findMany({
          where: { eventId: { in: input.authLogEventIds } },
        })
      : Promise.resolve([]),
  ]);

  const actionsToCreate =
    input.recommendedActions.length > 0
      ? input.recommendedActions
      : getDefaultRecommendedActions(input.severity);

  return prisma.$transaction(async (tx) => {
    const incident = await tx.incident.create({
      data: {
        incidentCode,
        title: input.title,
        summary: input.summary,
        userId: input.userId,
        severity: input.severity,
        status: "OPEN",
        riskScore: input.riskScore ?? null,
        source: input.source,
      },
    });

    const signalsData: any[] = [];

    for (const email of emails) {
      signalsData.push({
        incidentId: incident.id,
        signalType: "EMAIL",
        emailId: email.id,
        occurredAt: email.receivedAt ?? email.createdAt,
        label: `Email received: ${email.subject}`,
        details: { sender: email.sender, emailCode: email.emailCode, source: email.source },
      });
    }

    for (const url of urls) {
      signalsData.push({
        incidentId: incident.id,
        signalType: "URL",
        urlId: url.id,
        occurredAt: url.createdAt,
        label: `URL evidence (${url.verdict})`,
        details: { rawUrl: url.rawUrl, finalUrl: url.finalUrl, source: url.source },
      });
    }

    for (const log of authLogs) {
      signalsData.push({
        incidentId: incident.id,
        signalType: "AUTH_LOG",
        authLogId: log.id,
        occurredAt: log.timestampUtc,
        label: `${log.eventType} from ${log.city}, ${log.country}`,
        details: {
          eventId: log.eventId,
          ip: log.ip,
          deviceId: log.deviceId,
          isFlagged: log.isFlagged,
          flagType: log.flagType,
          flagSource: log.flagSource,
        },
      });
    }

    if (signalsData.length) {
      await tx.incidentSignal.createMany({ data: signalsData });
    }

    await tx.recommendedAction.createMany({
      data: actionsToCreate.map((action) => ({
        incidentId: incident.id,
        title: action.title,
        detail: action.detail,
        priority: action.priority,
      })),
    });

    return tx.incident.findUnique({
      where: { id: incident.id },
      include: { signals: true, actions: true },
    });
  });
}

/**
 * Explicitly creates a MOCK demonstration incident from already ingested
 * detector-visible samples (never reads data/ground_truth/).
 */
export async function generateMockDemoIncident() {
  const email = await prisma.emailEvidence.findFirst({
    orderBy: { id: "asc" },
    include: { urls: true },
  });

  if (!email) {
    const error = new Error(
      "Import sample emails or upload a .eml file before generating a mock incident.",
    ) as Error & { statusCode?: number };
    error.statusCode = 400;
    throw error;
  }

  const targetUser = email.targetUserId || "u001";
  const authLogs = await prisma.authLog.findMany({
    where: { userId: targetUser },
    orderBy: { timestampUtc: "desc" },
    take: 3,
  });

  // Also ensure there is at least one clearly marked mock URL evidence card for the demo
  let mockUrlId: number | null = email.urls[0]?.id ?? null;
  if (!mockUrlId) {
    const mockUrl = await prisma.urlEvidence.create({
      data: {
        emailId: email.id,
        rawUrl: `https://demo-placeholder-${email.emailCode}.test/auth`,
        redirectChain: [
          `https://demo-placeholder-${email.emailCode}.test/auth`,
        ],
        finalUrl: `https://demo-placeholder-${email.emailCode}.test/auth`,
        verdict: "SUSPICIOUS",
        confidence: null,
        riskReasons: [
          "MOCK DEMO DATA — NOT an ML prediction. Replace via POST /api/integrations/ml/url-results.",
        ],
        source: "MOCK",
      },
    });
    mockUrlId = mockUrl.id;
  }

  return createIncidentFromSignals({
    title: `[MOCK DEMO] Correlated signal review for ${targetUser}`,
    summary:
      "Sample demonstration incident grouping an ingested email, placeholder URL evidence, and recent authentication logs. This is mock correlation data — not generated by an ML model.",
    userId: targetUser,
    severity: "HIGH",
    riskScore: 72,
    source: "MOCK",
    emailIds: [email.id],
    urlIds: mockUrlId ? [mockUrlId] : [],
    authLogEventIds: authLogs.map((l) => l.eventId),
    recommendedActions: getDefaultRecommendedActions("HIGH"),
  });
}

export async function updateIncident(
  id: number,
  data: {
    status?: "OPEN" | "INVESTIGATING" | "RESOLVED" | "FALSE_POSITIVE";
    severity?: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    analystNotes?: string | null;
  },
) {
  return prisma.incident.update({
    where: { id },
    data,
  });
}

export async function toggleRecommendedAction(
  incidentId: number,
  actionId: number,
  isCompleted: boolean,
) {
  const action = await prisma.recommendedAction.findFirst({
    where: { id: actionId, incidentId },
  });

  if (!action) {
    const error = new Error("Recommended action not found") as Error & {
      statusCode?: number;
    };
    error.statusCode = 404;
    throw error;
  }

  return prisma.recommendedAction.update({
    where: { id: actionId },
    data: {
      isCompleted,
      completedAt: isCompleted ? new Date() : null,
    },
  });
}

export async function generateInvestigationReport(
  incidentId: number,
  generatedBy: string,
) {
  const incident = await getIncidentById(incidentId);

  const emailCount = incident.signals.filter((s) => s.signalType === "EMAIL").length;
  const urlCount = incident.signals.filter((s) => s.signalType === "URL").length;
  const authCount = incident.signals.filter((s) => s.signalType === "AUTH_LOG").length;

  const disclaimer =
    incident.source === "MOCK"
      ? " (Contains mock placeholder evidence — ML modules not yet connected.)"
      : " (Built from ML-submitted evidence.)";

  const executiveSummary =
    `Incident ${incident.incidentCode} affecting ${incident.userId} is currently ${incident.status} ` +
    `with ${incident.severity} severity. It links ${emailCount} email artifact(s), ${urlCount} URL record(s), ` +
    `and ${authCount} authentication log event(s).${disclaimer}`;

  const evidenceSummary = {
    incidentCode: incident.incidentCode,
    userId: incident.userId,
    severity: incident.severity,
    status: incident.status,
    source: incident.source,
    counts: { emailCount, urlCount, authCount },
    timeline: incident.signals.map((s) => ({
      occurredAt: s.occurredAt,
      signalType: s.signalType,
      label: s.label,
      details: s.details,
    })),
  };

  const recommendations = incident.actions.map((a) => ({
    title: a.title,
    priority: a.priority,
    isCompleted: a.isCompleted,
    detail: a.detail,
  }));

  return prisma.investigationReport.create({
    data: {
      incidentId: incident.id,
      executiveSummary,
      evidenceSummary,
      recommendations,
      source: incident.source,
      generatedBy,
    },
  });
}
