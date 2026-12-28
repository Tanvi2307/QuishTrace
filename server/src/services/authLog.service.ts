import fs from "fs/promises";
import path from "path";
import { prisma } from "../config/db";
import { env } from "../config/env";
import { parseAuthLogsCsv, type RawAuthLogRow } from "../utils/csvParser";

export async function ingestAuthLogRows(rows: RawAuthLogRow[]) {
  if (!rows.length) {
    return { totalReceived: 0, inserted: 0, skipped: 0 };
  }

  const data = rows
    .map((row) => {
      const ts = new Date(row.timestamp_utc);
      if (Number.isNaN(ts.getTime())) return null;
      return {
        eventId: row.event_id,
        timestampUtc: ts,
        userId: row.user_id,
        eventType: row.event_type,
        city: row.city,
        country: row.country,
        lat: row.lat,
        lon: row.lon,
        ip: row.ip,
        deviceId: row.device_id,
        isFlagged: false,
        flagSource: "NONE",
      };
    })
    .filter((item): item is NonNullable<typeof item> => item !== null);

  const CHUNK = 500;
  let inserted = 0;

  for (let i = 0; i < data.length; i += CHUNK) {
    const slice = data.slice(i, i + CHUNK);
    const result = await prisma.authLog.createMany({
      data: slice,
      skipDuplicates: true,
    });
    inserted += result.count;
  }

  return {
    totalReceived: rows.length,
    inserted,
    skipped: data.length - inserted,
  };
}

export async function importSampleAuthLogs() {
  const csvPath = path.join(env.SAMPLE_DATA_DIR, "auth_logs.csv");
  let csvText: string;
  try {
    csvText = await fs.readFile(csvPath, "utf8");
  } catch {
    const error = new Error(
      `Sample auth logs file not found: ${csvPath}`,
    ) as Error & { statusCode?: number };
    error.statusCode = 404;
    throw error;
  }

  const rows = parseAuthLogsCsv(csvText);
  return ingestAuthLogRows(rows);
}

export async function listAuthLogs(params: {
  page: number;
  limit: number;
  search?: string;
  userId?: string;
  eventType?: string;
  city?: string;
  flaggedOnly?: boolean;
}) {
  const where: any = {};

  if (params.userId?.trim()) {
    where.userId = { equals: params.userId.trim(), mode: "insensitive" };
  }
  if (params.eventType?.trim()) {
    where.eventType = params.eventType.trim();
  }
  if (params.city?.trim()) {
    where.city = { contains: params.city.trim(), mode: "insensitive" };
  }
  if (params.flaggedOnly) {
    where.isFlagged = true;
  }
  if (params.search?.trim()) {
    const q = params.search.trim();
    where.OR = [
      { eventId: { contains: q, mode: "insensitive" } },
      { userId: { contains: q, mode: "insensitive" } },
      { city: { contains: q, mode: "insensitive" } },
      { ip: { contains: q, mode: "insensitive" } },
      { deviceId: { contains: q, mode: "insensitive" } },
    ];
  }

  const [items, total, flaggedCount, uniqueUsers] = await Promise.all([
    prisma.authLog.findMany({
      where,
      orderBy: { timestampUtc: "desc" },
      skip: (params.page - 1) * params.limit,
      take: params.limit,
    }),
    prisma.authLog.count({ where }),
    prisma.authLog.count({ where: { isFlagged: true } }),
    prisma.authLog.groupBy({ by: ["userId"] }).then((g) => g.length),
  ]);

  return {
    items,
    summary: { totalLogs: await prisma.authLog.count(), flaggedCount, uniqueUsers },
    pagination: {
      page: params.page,
      limit: params.limit,
      total,
      totalPages: Math.max(1, Math.ceil(total / params.limit)),
    },
  };
}
