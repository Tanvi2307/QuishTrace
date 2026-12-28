import fs from "fs/promises";
import path from "path";
import { prisma } from "../config/db";
import { env } from "../config/env";
import { parseEmlBuffer } from "../utils/emlParser";
import { generateShortCode, hashBuffer } from "../utils/hash";
import {
  buildMockQrEvidence,
  buildMockUrlAssessment,
} from "./detectionAdapter";

async function ensureUploadDir(subPath = "") {
  const dir = path.join(env.UPLOAD_DIR, subPath);
  await fs.mkdir(dir, { recursive: true });
  return dir;
}

export async function ingestEmlBuffer(
  rawBuffer: Buffer,
  originalFilename: string,
  source: "UPLOAD" | "SAMPLE",
  preferredCode?: string,
) {
  const contentHash = hashBuffer(rawBuffer);

  const existing = await prisma.emailEvidence.findUnique({
    where: { contentHash },
    include: { attachments: true, urls: true },
  });

  if (existing) {
    return { email: existing, duplicate: true };
  }

  const parsed = parseEmlBuffer(rawBuffer);
  const emailCode = preferredCode || generateShortCode("EML");

  const emailDir = await ensureUploadDir("emails");
  const safeBase = path.basename(originalFilename).replace(/[^a-zA-Z0-9._-]/g, "_");
  const storedFileName = `${emailCode}_${Date.now()}_${safeBase}`;
  const fullEmailPath = path.join(emailDir, storedFileName);
  await fs.writeFile(fullEmailPath, rawBuffer);

  const attachDir = await ensureUploadDir(path.join("attachments", emailCode));

  const created = await prisma.$transaction(async (tx) => {
    const email = await tx.emailEvidence.create({
      data: {
        emailCode,
        sender: parsed.sender,
        recipient: parsed.recipient,
        subject: parsed.subject,
        receivedAt: parsed.receivedAt,
        bodyText: parsed.bodyText,
        textUrls: parsed.textUrls,
        rawFilename: originalFilename,
        storagePath: path.relative(env.UPLOAD_DIR, fullEmailPath),
        targetUserId: parsed.targetUserId,
        contentHash,
        source,
      },
    });

    for (let i = 0; i < parsed.attachments.length; i++) {
      const att = parsed.attachments[i];
      if (!att) continue;
      const attHash = hashBuffer(att.data);
      const safePart = att.partName.replace(/[^a-zA-Z0-9._-]/g, "_");
      const ext = att.contentType === "image/png" ? ".png" : "";
      const attFilename = `${i + 1}_${safePart}${safePart.includes(".") ? "" : ext}`;
      const fullAttPath = path.join(attachDir, attFilename);
      await fs.writeFile(fullAttPath, att.data);

      const qrInfo = env.USE_MOCK_DETECTION
        ? buildMockQrEvidence(att.contentType.startsWith("image/"), emailCode)
        : { qrPayloads: [], qrSource: "NONE" as const };

      await tx.emailAttachment.create({
        data: {
          emailId: email.id,
          partName: att.partName,
          contentType: att.contentType,
          isInline: att.isInline,
          sizeBytes: att.data.byteLength,
          contentHash: attHash,
          storagePath: path.relative(env.UPLOAD_DIR, fullAttPath),
          qrPayloads: qrInfo.qrPayloads,
          qrSource: qrInfo.qrSource,
        },
      });
    }

    for (const url of parsed.textUrls) {
      const mock = buildMockUrlAssessment(url);
      await tx.urlEvidence.create({
        data: {
          emailId: email.id,
          rawUrl: url,
          redirectChain: [url],
          finalUrl: url,
          verdict: mock.verdict,
          confidence: mock.confidence,
          riskReasons: mock.riskReasons,
          source: mock.source,
        },
      });
    }

    return tx.emailEvidence.findUnique({
      where: { id: email.id },
      include: { attachments: true, urls: true },
    });
  });

  return { email: created, duplicate: false };
}

export async function importSampleEmails() {
  const sampleEmailDir = path.join(env.SAMPLE_DATA_DIR, "emails");
  let entries: string[];
  try {
    entries = (await fs.readdir(sampleEmailDir))
      .filter((f) => f.toLowerCase().endsWith(".eml"))
      .sort();
  } catch {
    const error = new Error(
      `Sample email directory not found: ${sampleEmailDir}`,
    ) as Error & { statusCode?: number };
    error.statusCode = 404;
    throw error;
  }

  let imported = 0;
  let skipped = 0;

  for (const filename of entries) {
    const fullPath = path.join(sampleEmailDir, filename);
    const buffer = await fs.readFile(fullPath);
    const code = path.basename(filename, path.extname(filename));
    const result = await ingestEmlBuffer(buffer, filename, "SAMPLE", code);
    if (result.duplicate) {
      skipped++;
    } else {
      imported++;
    }
  }

  return { totalFound: entries.length, imported, skipped };
}

export async function listEmails(params: {
  page: number;
  limit: number;
  search?: string;
  source?: string;
}) {
  const where: any = {};
  if (params.source && ["UPLOAD", "SAMPLE"].includes(params.source)) {
    where.source = params.source;
  }
  if (params.search?.trim()) {
    const q = params.search.trim();
    where.OR = [
      { emailCode: { contains: q, mode: "insensitive" } },
      { subject: { contains: q, mode: "insensitive" } },
      { sender: { contains: q, mode: "insensitive" } },
      { recipient: { contains: q, mode: "insensitive" } },
      { targetUserId: { contains: q, mode: "insensitive" } },
    ];
  }

  const [items, total] = await Promise.all([
    prisma.emailEvidence.findMany({
      where,
      orderBy: [{ receivedAt: "desc" }, { createdAt: "desc" }],
      skip: (params.page - 1) * params.limit,
      take: params.limit,
      include: {
        _count: { select: { attachments: true, urls: true, signals: true } },
        attachments: {
          select: { id: true, partName: true, contentType: true, isInline: true, qrSource: true },
        },
      },
    }),
    prisma.emailEvidence.count({ where }),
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

export async function getEmailById(id: number) {
  const email = await prisma.emailEvidence.findUnique({
    where: { id },
    include: {
      attachments: { orderBy: { id: "asc" } },
      urls: { orderBy: { id: "asc" } },
      signals: {
        include: {
          incident: {
            select: { id: true, incidentCode: true, title: true, severity: true, status: true },
          },
        },
      },
    },
  });

  if (!email) {
    const error = new Error("Email evidence not found") as Error & {
      statusCode?: number;
    };
    error.statusCode = 404;
    throw error;
  }

  return email;
}

export async function getAttachmentFile(emailId: number, attachmentId: number) {
  const attachment = await prisma.emailAttachment.findFirst({
    where: { id: attachmentId, emailId },
  });

  if (!attachment || !attachment.storagePath) {
    const error = new Error("Attachment not found") as Error & {
      statusCode?: number;
    };
    error.statusCode = 404;
    throw error;
  }

  const resolvedPath = path.resolve(env.UPLOAD_DIR, attachment.storagePath);
  // Path traversal protection
  if (!resolvedPath.startsWith(env.UPLOAD_DIR)) {
    const error = new Error("Invalid attachment path") as Error & {
      statusCode?: number;
    };
    error.statusCode = 403;
    throw error;
  }

  const data = await fs.readFile(resolvedPath);
  return { attachment, data };
}
