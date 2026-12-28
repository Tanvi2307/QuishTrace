/**
 * Lightweight structural .eml parser for the PERN API layer.
 * Reads MIME headers, text/html bodies, plain-text URLs, and image attachments.
 *
 * IMPORTANT:
 * - Does NOT decode QR codes (that belongs to the ML/Python team).
 * - Does NOT make any network request or open any URL.
 */

const URL_RE = /https?:\/\/[^\s<>"')\]]+/gi;

export interface ParsedAttachment {
  partName: string;
  contentType: string;
  isInline: boolean;
  data: Buffer;
}

export interface ParsedEml {
  sender: string;
  recipient: string;
  subject: string;
  receivedAt: Date | null;
  bodyText: string;
  textUrls: string[];
  targetUserId: string | null;
  attachments: ParsedAttachment[];
}

function unfoldHeaders(rawHeader: string): Record<string, string> {
  const headers: Record<string, string> = {};
  const lines = rawHeader.replace(/\r\n/g, "\n").split("\n");
  let currentKey = "";

  for (const line of lines) {
    if (!line.trim()) continue;
    if (/^[ \t]/.test(line) && currentKey) {
      headers[currentKey] = `${headers[currentKey]} ${line.trim()}`.trim();
      continue;
    }
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    headers[key] = val;
    currentKey = key;
  }
  return headers;
}

function splitHeaderBody(raw: string): { headerText: string; bodyText: string } {
  const normalized = raw.replace(/\r\n/g, "\n");
  const idx = normalized.indexOf("\n\n");
  if (idx === -1) {
    return { headerText: normalized, bodyText: "" };
  }
  return {
    headerText: normalized.slice(0, idx),
    bodyText: normalized.slice(idx + 2),
  };
}

function getBoundary(contentTypeHeader: string): string | null {
  const match = contentTypeHeader.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
  return match?.[1] || match?.[2] || null;
}

function getParam(header: string, paramName: string): string | null {
  const regex = new RegExp(
    `${paramName}=(?:"([^"]+)"|([^;\\s]+))`,
    "i",
  );
  const match = header.match(regex);
  return match?.[1] || match?.[2] || null;
}

function decodeQuotedPrintable(input: string): string {
  const softRemoved = input.replace(/=\r?\n/g, "");
  return softRemoved.replace(/=([0-9A-Fa-f]{2})/g, (_m, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
}

function stripHtmlTags(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function walkMimePart(
  rawPart: string,
  textParts: string[],
  attachments: ParsedAttachment[],
  depth = 0,
): void {
  if (depth > 8) return;

  const { headerText, bodyText } = splitHeaderBody(rawPart);
  const headers = unfoldHeaders(headerText);
  const contentTypeHeader = headers["content-type"] || "text/plain";
  const contentType = contentTypeHeader.split(";")[0]?.trim().toLowerCase() || "text/plain";
  const transferEncoding = (headers["content-transfer-encoding"] || "").toLowerCase();
  const disposition = headers["content-disposition"] || "";

  if (contentType.startsWith("multipart/")) {
    const boundary = getBoundary(contentTypeHeader);
    if (!boundary) return;
    const delimiter = `--${boundary}`;
    const chunks = bodyText.split(delimiter);
    for (let i = 1; i < chunks.length; i++) {
      const chunk = chunks[i];
      if (!chunk || chunk.startsWith("--")) break;
      const trimmed = chunk.replace(/^\n/, "").replace(/\n$/, "");
      if (trimmed.trim()) {
        walkMimePart(trimmed, textParts, attachments, depth + 1);
      }
    }
    return;
  }

  const filename =
    getParam(disposition, "filename") || getParam(contentTypeHeader, "name");
  const contentId = (headers["content-id"] || "").replace(/[<>]/g, "").trim();

  if (contentType.startsWith("image/") || filename) {
    let data: Buffer;
    if (transferEncoding.includes("base64")) {
      data = Buffer.from(bodyText.replace(/\s+/g, ""), "base64");
    } else {
      data = Buffer.from(bodyText, "utf8");
    }
    const isInline =
      disposition.toLowerCase().includes("inline") ||
      (Boolean(contentId) && !filename);
    attachments.push({
      partName: filename || contentId || `inline-${attachments.length + 1}`,
      contentType,
      isInline,
      data,
    });
    return;
  }

  if (contentType === "text/plain" || contentType === "text/html") {
    let decoded = bodyText;
    if (transferEncoding.includes("base64")) {
      decoded = Buffer.from(bodyText.replace(/\s+/g, ""), "base64").toString("utf8");
    } else if (transferEncoding.includes("quoted-printable")) {
      decoded = decodeQuotedPrintable(bodyText);
    }
    textParts.push(contentType === "text/html" ? stripHtmlTags(decoded) : decoded.trim());
  }
}

function extractTargetUserId(recipient: string): string | null {
  const match = recipient.match(/\b(u\d{3,})\b/i);
  if (match?.[1]) return match[1].toLowerCase();
  const localPart = recipient.split("@")[0]?.replace(/[<>\s"]/g, "");
  return localPart ? localPart.toLowerCase() : null;
}

export function parseEmlBuffer(rawBuffer: Buffer): ParsedEml {
  const rawString = rawBuffer.toString("utf8");
  const { headerText } = splitHeaderBody(rawString);
  const headers = unfoldHeaders(headerText);

  const textParts: string[] = [];
  const attachments: ParsedAttachment[] = [];
  walkMimePart(rawString, textParts, attachments);

  const combinedBody = Array.from(new Set(textParts.filter(Boolean))).join("\n\n");
  const urlMatches = combinedBody.match(URL_RE) || [];
  const textUrls = Array.from(new Set(urlMatches)).sort();

  const parsedDate = headers["date"] ? new Date(headers["date"]) : null;
  const receivedAt =
    parsedDate && !Number.isNaN(parsedDate.getTime()) ? parsedDate : null;

  const recipient = headers["to"] || "";

  return {
    sender: headers["from"] || "unknown@sender.invalid",
    recipient,
    subject: headers["subject"] || "(no subject)",
    receivedAt,
    bodyText: combinedBody || "(empty body)",
    textUrls,
    targetUserId: extractTargetUserId(recipient),
    attachments,
  };
}
