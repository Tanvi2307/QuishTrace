export interface RawAuthLogRow {
  event_id: string;
  timestamp_utc: string;
  user_id: string;
  event_type: string;
  city: string;
  country: string;
  lat: number;
  lon: number;
  ip: string;
  device_id: string;
}

function splitCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = "";
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      result.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

export function parseAuthLogsCsv(csvText: string): RawAuthLogRow[] {
  const lines = csvText
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length < 2) {
    return [];
  }

  const headerLine = lines[0];
  if (!headerLine) return [];
  const headers = splitCsvLine(headerLine).map((h) => h.toLowerCase());

  const required = [
    "event_id",
    "timestamp_utc",
    "user_id",
    "event_type",
    "city",
    "country",
    "lat",
    "lon",
    "ip",
    "device_id",
  ];
  for (const col of required) {
    if (!headers.includes(col)) {
      throw new Error(`Missing required CSV column: ${col}`);
    }
  }

  const indexOf = (col: string) => headers.indexOf(col);
  const rows: RawAuthLogRow[] = [];

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const vals = splitCsvLine(line);
    const lat = Number(vals[indexOf("lat")]);
    const lon = Number(vals[indexOf("lon")]);
    if (Number.isNaN(lat) || Number.isNaN(lon)) continue;

    const eventId = vals[indexOf("event_id")] || "";
    const timestampUtc = vals[indexOf("timestamp_utc")] || "";
    const userId = vals[indexOf("user_id")] || "";
    if (!eventId || !timestampUtc || !userId) continue;

    rows.push({
      event_id: eventId,
      timestamp_utc: timestampUtc,
      user_id: userId,
      event_type: vals[indexOf("event_type")] || "unknown",
      city: vals[indexOf("city")] || "Unknown",
      country: vals[indexOf("country")] || "XX",
      lat,
      lon,
      ip: vals[indexOf("ip")] || "0.0.0.0",
      device_id: vals[indexOf("device_id")] || "unknown",
    });
  }

  return rows;
}
