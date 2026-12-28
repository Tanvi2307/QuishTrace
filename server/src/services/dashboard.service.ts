import { prisma } from "../config/db";
import { env } from "../config/env";

export async function getDashboardSummary() {
  const [
    totalEmails,
    totalAttachments,
    totalUrls,
    totalAuthLogs,
    flaggedAuthLogs,
    totalIncidents,
    openIncidents,
    investigatingIncidents,
    resolvedIncidents,
    severityGroups,
    recentIncidents,
    recentEmails,
    mlWebhookCount,
  ] = await Promise.all([
    prisma.emailEvidence.count(),
    prisma.emailAttachment.count(),
    prisma.urlEvidence.count(),
    prisma.authLog.count(),
    prisma.authLog.count({ where: { isFlagged: true } }),
    prisma.incident.count(),
    prisma.incident.count({ where: { status: "OPEN" } }),
    prisma.incident.count({ where: { status: "INVESTIGATING" } }),
    prisma.incident.count({ where: { status: "RESOLVED" } }),
    prisma.incident.groupBy({
      by: ["severity"],
      _count: { severity: true },
    }),
    prisma.incident.findMany({
      orderBy: { createdAt: "desc" },
      take: 6,
      include: { _count: { select: { signals: true, actions: true } } },
    }),
    prisma.emailEvidence.findMany({
      orderBy: { createdAt: "desc" },
      take: 5,
      include: { _count: { select: { attachments: true, urls: true } } },
    }),
    prisma.mlWebhookEvent.count(),
  ]);

  const severityBreakdown = {
    LOW: 0,
    MEDIUM: 0,
    HIGH: 0,
    CRITICAL: 0,
  };
  for (const row of severityGroups) {
    if (row.severity in severityBreakdown) {
      severityBreakdown[row.severity as keyof typeof severityBreakdown] =
        row._count.severity;
    }
  }

  return {
    mockMode: env.USE_MOCK_DETECTION,
    counts: {
      emails: totalEmails,
      attachments: totalAttachments,
      urls: totalUrls,
      authLogs: totalAuthLogs,
      flaggedAuthLogs,
      incidents: totalIncidents,
      openIncidents,
      investigatingIncidents,
      resolvedIncidents,
      mlWebhookEvents: mlWebhookCount,
    },
    severityBreakdown,
    recentIncidents,
    recentEmails,
  };
}

export async function getIntegrationStatus() {
  const [recentEvents, mlUrlsCount, mlLogsCount, mlIncidentsCount] =
    await Promise.all([
      prisma.mlWebhookEvent.findMany({
        orderBy: { receivedAt: "desc" },
        take: 15,
      }),
      prisma.urlEvidence.count({ where: { source: "ML" } }),
      prisma.authLog.count({ where: { flagSource: "ML" } }),
      prisma.incident.count({ where: { source: "ML" } }),
    ]);

  return {
    useMockDetection: env.USE_MOCK_DETECTION,
    hmacVerificationConfigured: Boolean(env.ML_WEBHOOK_SECRET),
    modules: [
      {
        name: "QR Extraction Service",
        owner: "ML / Python Team",
        mode: env.USE_MOCK_DETECTION ? "MOCK_PLACEHOLDER" : "LIVE",
        endpoint: "POST /api/integrations/ml/url-results",
        receivedCount: mlUrlsCount,
      },
      {
        name: "Phishing URL Classifier",
        owner: "ML / Python Team",
        mode: mlUrlsCount > 0 ? "ML_DATA_PRESENT" : "MOCK_PLACEHOLDER",
        endpoint: "POST /api/integrations/ml/url-results",
        receivedCount: mlUrlsCount,
      },
      {
        name: "Auth Log Anomaly Detector",
        owner: "ML / Python Team",
        mode: mlLogsCount > 0 ? "ML_DATA_PRESENT" : "MOCK_PLACEHOLDER",
        endpoint: "POST /api/integrations/ml/auth-anomalies",
        receivedCount: mlLogsCount,
      },
      {
        name: "Incident Correlation Engine",
        owner: "ML / Python Team",
        mode: mlIncidentsCount > 0 ? "ML_DATA_PRESENT" : "MOCK_PLACEHOLDER",
        endpoint: "POST /api/integrations/ml/incidents",
        receivedCount: mlIncidentsCount,
      },
    ],
    recentWebhookEvents: recentEvents,
  };
}
