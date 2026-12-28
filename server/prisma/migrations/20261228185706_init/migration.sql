-- CreateTable
CREATE TABLE "AnalystUser" (
    "id" SERIAL NOT NULL,
    "fullname" TEXT NOT NULL,
    "username" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "password" TEXT NOT NULL,
    "role" TEXT NOT NULL DEFAULT 'ANALYST',
    "accessToken" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AnalystUser_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EmailEvidence" (
    "id" SERIAL NOT NULL,
    "emailCode" TEXT NOT NULL,
    "sender" TEXT NOT NULL,
    "recipient" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "receivedAt" TIMESTAMP(3),
    "bodyText" TEXT NOT NULL,
    "textUrls" JSONB NOT NULL,
    "rawFilename" TEXT NOT NULL,
    "storagePath" TEXT NOT NULL,
    "targetUserId" TEXT,
    "contentHash" TEXT NOT NULL,
    "source" TEXT NOT NULL DEFAULT 'UPLOAD',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "EmailEvidence_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EmailAttachment" (
    "id" SERIAL NOT NULL,
    "emailId" INTEGER NOT NULL,
    "partName" TEXT NOT NULL,
    "contentType" TEXT NOT NULL,
    "isInline" BOOLEAN NOT NULL DEFAULT false,
    "sizeBytes" INTEGER NOT NULL,
    "contentHash" TEXT NOT NULL,
    "storagePath" TEXT,
    "qrPayloads" JSONB NOT NULL,
    "qrSource" TEXT NOT NULL DEFAULT 'NONE',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "EmailAttachment_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "UrlEvidence" (
    "id" SERIAL NOT NULL,
    "emailId" INTEGER,
    "rawUrl" TEXT NOT NULL,
    "redirectChain" JSONB NOT NULL,
    "finalUrl" TEXT NOT NULL,
    "verdict" TEXT NOT NULL DEFAULT 'UNKNOWN',
    "confidence" DOUBLE PRECISION,
    "riskReasons" JSONB NOT NULL,
    "source" TEXT NOT NULL DEFAULT 'MOCK',
    "modelVersion" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "UrlEvidence_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuthLog" (
    "id" SERIAL NOT NULL,
    "eventId" TEXT NOT NULL,
    "timestampUtc" TIMESTAMP(3) NOT NULL,
    "userId" TEXT NOT NULL,
    "eventType" TEXT NOT NULL,
    "city" TEXT NOT NULL,
    "country" TEXT NOT NULL,
    "lat" DOUBLE PRECISION NOT NULL,
    "lon" DOUBLE PRECISION NOT NULL,
    "ip" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "isFlagged" BOOLEAN NOT NULL DEFAULT false,
    "flagType" TEXT,
    "flagScore" DOUBLE PRECISION,
    "flagSource" TEXT NOT NULL DEFAULT 'NONE',
    "modelVersion" TEXT,
    "ingestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AuthLog_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Incident" (
    "id" SERIAL NOT NULL,
    "incidentCode" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "summary" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "severity" TEXT NOT NULL DEFAULT 'MEDIUM',
    "status" TEXT NOT NULL DEFAULT 'OPEN',
    "riskScore" INTEGER,
    "source" TEXT NOT NULL DEFAULT 'MOCK',
    "analystNotes" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Incident_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IncidentSignal" (
    "id" SERIAL NOT NULL,
    "incidentId" INTEGER NOT NULL,
    "signalType" TEXT NOT NULL,
    "emailId" INTEGER,
    "urlId" INTEGER,
    "authLogId" INTEGER,
    "occurredAt" TIMESTAMP(3) NOT NULL,
    "label" TEXT NOT NULL,
    "details" JSONB,

    CONSTRAINT "IncidentSignal_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RecommendedAction" (
    "id" SERIAL NOT NULL,
    "incidentId" INTEGER NOT NULL,
    "title" TEXT NOT NULL,
    "detail" TEXT NOT NULL,
    "priority" TEXT NOT NULL DEFAULT 'MEDIUM',
    "isCompleted" BOOLEAN NOT NULL DEFAULT false,
    "completedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RecommendedAction_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "InvestigationReport" (
    "id" SERIAL NOT NULL,
    "incidentId" INTEGER NOT NULL,
    "executiveSummary" TEXT NOT NULL,
    "evidenceSummary" JSONB NOT NULL,
    "recommendations" JSONB NOT NULL,
    "source" TEXT NOT NULL DEFAULT 'MOCK',
    "generatedBy" TEXT,
    "generatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "InvestigationReport_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "MlWebhookEvent" (
    "id" SERIAL NOT NULL,
    "eventId" TEXT NOT NULL,
    "eventType" TEXT NOT NULL,
    "signatureValid" BOOLEAN NOT NULL DEFAULT false,
    "status" TEXT NOT NULL,
    "payload" JSONB NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "MlWebhookEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "AnalystUser_username_key" ON "AnalystUser"("username");

-- CreateIndex
CREATE UNIQUE INDEX "AnalystUser_email_key" ON "AnalystUser"("email");

-- CreateIndex
CREATE UNIQUE INDEX "AnalystUser_accessToken_key" ON "AnalystUser"("accessToken");

-- CreateIndex
CREATE UNIQUE INDEX "EmailEvidence_emailCode_key" ON "EmailEvidence"("emailCode");

-- CreateIndex
CREATE UNIQUE INDEX "EmailEvidence_contentHash_key" ON "EmailEvidence"("contentHash");

-- CreateIndex
CREATE INDEX "EmailEvidence_targetUserId_idx" ON "EmailEvidence"("targetUserId");

-- CreateIndex
CREATE INDEX "EmailEvidence_receivedAt_idx" ON "EmailEvidence"("receivedAt");

-- CreateIndex
CREATE INDEX "EmailEvidence_createdAt_idx" ON "EmailEvidence"("createdAt");

-- CreateIndex
CREATE INDEX "EmailAttachment_emailId_idx" ON "EmailAttachment"("emailId");

-- CreateIndex
CREATE INDEX "UrlEvidence_emailId_idx" ON "UrlEvidence"("emailId");

-- CreateIndex
CREATE INDEX "UrlEvidence_finalUrl_idx" ON "UrlEvidence"("finalUrl");

-- CreateIndex
CREATE INDEX "UrlEvidence_verdict_idx" ON "UrlEvidence"("verdict");

-- CreateIndex
CREATE INDEX "UrlEvidence_source_idx" ON "UrlEvidence"("source");

-- CreateIndex
CREATE UNIQUE INDEX "AuthLog_eventId_key" ON "AuthLog"("eventId");

-- CreateIndex
CREATE INDEX "AuthLog_userId_timestampUtc_idx" ON "AuthLog"("userId", "timestampUtc");

-- CreateIndex
CREATE INDEX "AuthLog_isFlagged_idx" ON "AuthLog"("isFlagged");

-- CreateIndex
CREATE INDEX "AuthLog_eventType_idx" ON "AuthLog"("eventType");

-- CreateIndex
CREATE INDEX "AuthLog_city_idx" ON "AuthLog"("city");

-- CreateIndex
CREATE UNIQUE INDEX "Incident_incidentCode_key" ON "Incident"("incidentCode");

-- CreateIndex
CREATE INDEX "Incident_userId_idx" ON "Incident"("userId");

-- CreateIndex
CREATE INDEX "Incident_status_severity_idx" ON "Incident"("status", "severity");

-- CreateIndex
CREATE INDEX "Incident_createdAt_idx" ON "Incident"("createdAt");

-- CreateIndex
CREATE INDEX "IncidentSignal_incidentId_occurredAt_idx" ON "IncidentSignal"("incidentId", "occurredAt");

-- CreateIndex
CREATE INDEX "IncidentSignal_signalType_idx" ON "IncidentSignal"("signalType");

-- CreateIndex
CREATE INDEX "RecommendedAction_incidentId_isCompleted_idx" ON "RecommendedAction"("incidentId", "isCompleted");

-- CreateIndex
CREATE INDEX "InvestigationReport_incidentId_generatedAt_idx" ON "InvestigationReport"("incidentId", "generatedAt");

-- CreateIndex
CREATE UNIQUE INDEX "MlWebhookEvent_eventId_key" ON "MlWebhookEvent"("eventId");

-- CreateIndex
CREATE INDEX "MlWebhookEvent_eventType_idx" ON "MlWebhookEvent"("eventType");

-- CreateIndex
CREATE INDEX "MlWebhookEvent_receivedAt_idx" ON "MlWebhookEvent"("receivedAt");

-- AddForeignKey
ALTER TABLE "EmailAttachment" ADD CONSTRAINT "EmailAttachment_emailId_fkey" FOREIGN KEY ("emailId") REFERENCES "EmailEvidence"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "UrlEvidence" ADD CONSTRAINT "UrlEvidence_emailId_fkey" FOREIGN KEY ("emailId") REFERENCES "EmailEvidence"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentSignal" ADD CONSTRAINT "IncidentSignal_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "Incident"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentSignal" ADD CONSTRAINT "IncidentSignal_emailId_fkey" FOREIGN KEY ("emailId") REFERENCES "EmailEvidence"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentSignal" ADD CONSTRAINT "IncidentSignal_urlId_fkey" FOREIGN KEY ("urlId") REFERENCES "UrlEvidence"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentSignal" ADD CONSTRAINT "IncidentSignal_authLogId_fkey" FOREIGN KEY ("authLogId") REFERENCES "AuthLog"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RecommendedAction" ADD CONSTRAINT "RecommendedAction_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "Incident"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "InvestigationReport" ADD CONSTRAINT "InvestigationReport_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "Incident"("id") ON DELETE CASCADE ON UPDATE CASCADE;
