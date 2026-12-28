export interface AnalystUser {
  id: number;
  fullname: string;
  username: string;
  email: string;
  role: string;
  createdAt?: string;
}

export interface Pagination {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
}

export interface EmailAttachment {
  id: number;
  emailId?: number;
  partName: string;
  contentType: string;
  isInline: boolean;
  sizeBytes?: number;
  contentHash?: string;
  qrPayloads?: string[];
  qrSource: "NONE" | "MOCK" | "ML" | string;
}

export interface UrlEvidence {
  id: number;
  emailId: number | null;
  rawUrl: string;
  redirectChain: string[];
  finalUrl: string;
  verdict: "UNKNOWN" | "BENIGN" | "SUSPICIOUS" | "MALICIOUS" | string;
  confidence: number | null;
  riskReasons: string[];
  source: "MOCK" | "ML" | string;
  modelVersion?: string | null;
  createdAt: string;
}

export interface EmailEvidence {
  id: number;
  emailCode: string;
  sender: string;
  recipient: string;
  subject: string;
  receivedAt: string | null;
  bodyText?: string;
  textUrls?: string[];
  rawFilename: string;
  targetUserId: string | null;
  contentHash?: string;
  source: "UPLOAD" | "SAMPLE" | string;
  createdAt: string;
  attachments?: EmailAttachment[];
  urls?: UrlEvidence[];
  signals?: Array<{
    incident: {
      id: number;
      incidentCode: string;
      title: string;
      severity: string;
      status: string;
    };
  }>;
  _count?: {
    attachments: number;
    urls: number;
    signals: number;
  };
}

export interface AuthLog {
  id: number;
  eventId: string;
  timestampUtc: string;
  userId: string;
  eventType: string;
  city: string;
  country: string;
  lat: number;
  lon: number;
  ip: string;
  deviceId: string;
  isFlagged: boolean;
  flagType: string | null;
  flagScore: number | null;
  flagSource: "NONE" | "MOCK" | "ML" | string;
  modelVersion?: string | null;
}

export interface RecommendedAction {
  id: number;
  incidentId: number;
  title: string;
  detail: string;
  priority: "LOW" | "MEDIUM" | "HIGH" | string;
  isCompleted: boolean;
  completedAt: string | null;
}

export interface IncidentSignal {
  id: number;
  incidentId: number;
  signalType: "EMAIL" | "URL" | "AUTH_LOG" | string;
  occurredAt: string;
  label: string;
  details: Record<string, unknown> | null;
  email?: EmailEvidence | null;
  url?: UrlEvidence | null;
  authLog?: AuthLog | null;
}

export interface InvestigationReport {
  id: number;
  incidentId: number;
  executiveSummary: string;
  evidenceSummary: Record<string, unknown>;
  recommendations: Array<{
    title: string;
    priority: string;
    isCompleted: boolean;
    detail: string;
  }>;
  source: "MOCK" | "ML" | string;
  generatedBy: string | null;
  generatedAt: string;
}

export interface Incident {
  id: number;
  incidentCode: string;
  title: string;
  summary: string;
  userId: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | string;
  status: "OPEN" | "INVESTIGATING" | "RESOLVED" | "FALSE_POSITIVE" | string;
  riskScore: number | null;
  source: "MOCK" | "ML" | string;
  analystNotes: string | null;
  createdAt: string;
  updatedAt: string;
  signals?: IncidentSignal[];
  actions?: RecommendedAction[];
  reports?: InvestigationReport[];
  _count?: {
    signals: number;
    actions: number;
    reports?: number;
  };
}

export interface DashboardSummary {
  mockMode: boolean;
  counts: {
    emails: number;
    attachments: number;
    urls: number;
    authLogs: number;
    flaggedAuthLogs: number;
    incidents: number;
    openIncidents: number;
    investigatingIncidents: number;
    resolvedIncidents: number;
    mlWebhookEvents: number;
  };
  severityBreakdown: {
    LOW: number;
    MEDIUM: number;
    HIGH: number;
    CRITICAL: number;
  };
  recentIncidents: Incident[];
  recentEmails: EmailEvidence[];
}

export interface IntegrationStatus {
  useMockDetection: boolean;
  hmacVerificationConfigured: boolean;
  modules: Array<{
    name: string;
    owner: string;
    mode: string;
    endpoint: string;
    receivedCount: number;
  }>;
  recentWebhookEvents: Array<{
    id: number;
    eventId: string;
    eventType: string;
    signatureValid: boolean;
    status: string;
    receivedAt: string;
  }>;
}
