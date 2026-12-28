import type { NextFunction, Request, Response } from "express";
import {
  getAttachmentFile,
  getEmailById,
  importSampleEmails,
  ingestEmlBuffer,
  listEmails,
} from "../services/email.service";

export async function uploadEmailController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    if (!req.file) {
      return res.status(400).json({
        success: false,
        message: "Please upload a valid .eml file using the 'file' field.",
      });
    }

    const result = await ingestEmlBuffer(
      req.file.buffer,
      req.file.originalname,
      "UPLOAD",
    );

    return res.status(result.duplicate ? 200 : 201).json({
      success: true,
      message: result.duplicate
        ? "This email was already uploaded (matched by SHA-256 content hash)."
        : "Email uploaded and parsed successfully. QR/URL outputs are marked as mock placeholders until ML integration.",
      duplicate: result.duplicate,
      data: result.email,
    });
  } catch (error) {
    return next(error);
  }
}

export async function importSampleEmailsController(
  _req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const result = await importSampleEmails();
    return res.status(200).json({
      success: true,
      message: `Sample email import complete: ${result.imported} imported, ${result.skipped} already present.`,
      data: result,
    });
  } catch (error) {
    return next(error);
  }
}

export async function listEmailsController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const page = Math.max(1, Number(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 20));
    const search = typeof req.query.search === "string" ? req.query.search : undefined;
    const source = typeof req.query.source === "string" ? req.query.source : undefined;

    const data = await listEmails({ page, limit, search, source });
    return res.status(200).json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}

export async function getEmailByIdController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ success: false, message: "Invalid email ID" });
    }

    const email = await getEmailById(id);
    return res.status(200).json({ success: true, data: email });
  } catch (error) {
    return next(error);
  }
}

export async function getEmailAttachmentController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const emailId = Number(req.params.id);
    const attachmentId = Number(req.params.attachmentId);
    if (!Number.isInteger(emailId) || !Number.isInteger(attachmentId)) {
      return res.status(400).json({ success: false, message: "Invalid ID" });
    }

    const { attachment, data } = await getAttachmentFile(emailId, attachmentId);
    res.setHeader("Content-Type", attachment.contentType || "application/octet-stream");
    res.setHeader("X-Content-Type-Options", "nosniff");
    return res.status(200).send(data);
  } catch (error) {
    return next(error);
  }
}
