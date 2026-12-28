import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CATEGORIES, SEVERITIES } from "../src/lib/constants.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const dataPath = join(__dirname, "..", "public", "data", "news.json");
const requiredFields = ["id", "topic", "title", "summary", "source", "publishedAt", "category", "link", "impact", "severity"];
const validCategories = new Set(CATEGORIES);
const validSeverities = new Set(SEVERITIES);
const validRefreshStates = new Set(["success", "partial", "failed"]);
const cvePattern = /^CVE-\d{4}-\d{4,7}$/;

const raw = await readFile(dataPath, "utf8");
const payload = JSON.parse(raw);

if (!Array.isArray(payload.items)) {
  throw new Error("news.json must contain an items array.");
}

for (const field of ["generatedAt", "lastRefreshAttemptAt"]) {
  if (payload[field] && Number.isNaN(new Date(payload[field]).getTime())) {
    throw new Error(`news.json has an invalid ${field} value.`);
  }
}

if (payload.refreshStatus && !validRefreshStates.has(payload.refreshStatus.state)) {
  throw new Error("news.json refreshStatus.state must be success, partial, or failed.");
}

if (payload.sourceHealth !== undefined && !Array.isArray(payload.sourceHealth)) {
  throw new Error("news.json sourceHealth must be an array when present.");
}

const seenIds = new Set();

for (const [index, item] of payload.items.entries()) {
  for (const field of requiredFields) {
    if (!item[field] || typeof item[field] !== "string") {
      throw new Error(`Item ${index} is missing required string field: ${field}`);
    }
  }

  if (seenIds.has(item.id)) {
    throw new Error(`Duplicate item id detected: ${item.id}`);
  }
  seenIds.add(item.id);

  if (Number.isNaN(new Date(item.publishedAt).getTime())) {
    throw new Error(`Item ${index} (${item.id}) has an invalid publishedAt value.`);
  }

  if (!validCategories.has(item.category)) {
    throw new Error(`Item ${index} (${item.id}) has an unknown category: ${item.category}`);
  }

  if (!validSeverities.has(item.severity)) {
    throw new Error(`Item ${index} (${item.id}) has an invalid severity: ${item.severity}`);
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(item.link);
  } catch {
    throw new Error(`Item ${index} (${item.id}) has an invalid link URL: ${item.link}`);
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error(`Item ${index} (${item.id}) has a non-HTTP(S) link protocol: ${parsedUrl.protocol}`);
  }

  if (item.cves !== undefined) {
    if (!Array.isArray(item.cves) || item.cves.some((cve) => typeof cve !== "string" || !cvePattern.test(cve))) {
      throw new Error(`Item ${index} (${item.id}) has invalid cves entries.`);
    }
  }

  if (item.priorityScore !== undefined) {
    if (typeof item.priorityScore !== "number" || item.priorityScore < 0 || item.priorityScore > 100) {
      throw new Error(`Item ${index} (${item.id}) has an invalid priorityScore: ${item.priorityScore}`);
    }
  }
}

console.log(`Validated ${payload.items.length} news items.`);
