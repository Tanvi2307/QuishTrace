import type { NextFunction, Request, Response } from "express";
import { parseAuthLogsCsv } from "../utils/csvParser";
import { authLogsJsonUploadSchema } from "../validators/incident.validator";
import {
  importSampleAuthLogs,
  ingestAuthLogRows,
  listAuthLogs,
} from "../services/authLog.service";

export async function uploadAuthLogsController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    if (req.file) {
      const text = req.file.buffer.toString("utf8");
      const ext = req.file.originalname.toLowerCase();
      if (ext.endsWith(".json")) {
        const parsed = authLogsJsonUploadSchema.parse(JSON.parse(text));
        const result = await ingestAuthLogRows(parsed.events);
        return res.status(200).json({
          success: true,
          message: `Ingested ${result.inserted} auth log event(s) from JSON.`,
          data: result,
        });
      }
      const rows = parseAuthLogsCsv(text);
      const result = await ingestAuthLogRows(rows);
      return res.status(200).json({
        success: true,
        message: `Ingested ${result.inserted} auth log event(s) from CSV.`,
        data: result,
      });
    }

    const validated = authLogsJsonUploadSchema.parse(req.body);
    const result = await ingestAuthLogRows(validated.events);
    return res.status(200).json({
      success: true,
      message: `Ingested ${result.inserted} auth log event(s).`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
}

export async function importSampleAuthLogsController(
  _req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const result = await importSampleAuthLogs();
    return res.status(200).json({
      success: true,
      message: `Sample auth logs imported: ${result.inserted} added, ${result.skipped} skipped as duplicates.`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
}

export async function listAuthLogsController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const page = Math.max(1, Number(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 25));
    const search = typeof req.query.search === "string" ? req.query.search : undefined;
    const userId = typeof req.query.userId === "string" ? req.query.userId : undefined;
    const eventType =
      typeof req.query.eventType === "string" ? req.query.eventType : undefined;
    const city = typeof req.query.city === "string" ? req.query.city : undefined;
    const flaggedOnly = req.query.flaggedOnly === "true";

    const data = await listAuthLogs({
      page,
      limit,
      search,
      userId,
      eventType,
      city,
      flaggedOnly,
    });

    return res.status(200).json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}
