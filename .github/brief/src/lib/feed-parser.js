const NAMED_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  rsquo: "\u2019",
  lsquo: "\u2018",
  rdquo: "\u201D",
  ldquo: "\u201C",
  mdash: "\u2014",
  ndash: "\u2013",
  hellip: "\u2026",
  bull: "\u2022",
  copy: "\u00A9",
  reg: "\u00AE",
  trade: "\u2122",
  middot: "\u00B7"
};

const TRACKING_PARAMS = new Set(["fbclid", "gclid", "mc_cid", "mc_eid", "ref", "source"]);

export function decodeEntities(value = "") {
  let result = String(value);
  // Decode up to 2 passes to clean double-encoded RSS entities like &amp;#8217;
  for (let pass = 0; pass < 2; pass += 1) {
    const decoded = result.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (full, entity) => {
      if (entity.startsWith("#x") || entity.startsWith("#X")) {
        const codePoint = Number.parseInt(entity.slice(2), 16);
        return isValidCodePoint(codePoint) ? String.fromCodePoint(codePoint) : full;
      }
      if (entity.startsWith("#")) {
        const codePoint = Number.parseInt(entity.slice(1), 10);
        return isValidCodePoint(codePoint) ? String.fromCodePoint(codePoint) : full;
      }
      return NAMED_ENTITIES[entity.toLowerCase()] ?? full;
    });
    if (decoded === result) break;
    result = decoded;
  }
  return result;
}

function isValidCodePoint(codePoint) {
  return Number.isInteger(codePoint) && codePoint > 0 && codePoint <= 0x10ffff;
}

export function stripHtml(value = "") {
  return String(value)
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]+>/g, " ");
}

export function cleanText(value = "") {
  return decodeEntities(stripHtml(value))
    .replace(/\s*\[\s*(?:\.\.\.|…)\s*\]\s*$/g, "")
    .replace(/\s*Read more\s*$/i, "")
    .replace(/\s+/g, " ")
    .trim();
}

export function truncateAtWord(value = "", maxLength = 260) {
  const cleaned = String(value).trim();
  if (!cleaned) return "No summary was provided by the source feed.";
  if (cleaned.length <= maxLength) return cleaned;

  const slice = cleaned.slice(0, maxLength - 1);
  const lastSpace = slice.lastIndexOf(" ");
  const cut = lastSpace > maxLength * 0.6 ? slice.slice(0, lastSpace) : slice;
  return `${cut.replace(/[,;:\-–—]+$/, "").trim()}…`;
}

export function sanitizeHttpUrl(value = "") {
  const raw = cleanText(value);
  if (!raw) return "";
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    return parsed.toString();
  } catch {
    return "";
  }
}

const PROMO_TITLE_PATTERN = /^\s*\[(?:virtual event|webinar|sponsored|partner content)\]/i;

export function isPromotionalEvent(title = "") {
  return PROMO_TITLE_PATTERN.test(String(title));
}

export function normalizeDate(value, referenceNow = Date.now()) {
  const fallback = new Date(referenceNow).toISOString();
  if (!value) return fallback;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return fallback;
  // Clamp far-future timestamps (e.g., scheduled webinar promos) to current time
  if (date.getTime() > referenceNow + 6 * 3_600_000) {
    return fallback;
  }
  return date.toISOString();
}

export function stableId(value) {
  let hash = 2166136261;
  const input = String(value);
  for (let index = 0; index < input.length; index += 1) {
    hash ^= input.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return `news-${(hash >>> 0).toString(36)}`;
}

export function parseFeed(xml, source) {
  const channelItems = extractBlocks(xml, "item");
  if (channelItems.length) {
    return channelItems.map((block) => ({
      title: cleanText(textFromTag(block, "title")),
      rawSummary: cleanText(firstText(block, ["description", "content:encoded", "summary"])),
      link: sanitizeHttpUrl(textFromTag(block, "link") || extractAtomLink(block)),
      publishedAt: normalizeDate(firstText(block, ["pubDate", "dc:date", "published", "updated"])),
      source: source.name
    }));
  }

  return extractBlocks(xml, "entry").map((block) => ({
    title: cleanText(textFromTag(block, "title")),
    rawSummary: cleanText(firstText(block, ["summary", "content"])),
    link: sanitizeHttpUrl(extractAtomLink(block) || textFromTag(block, "link")),
    publishedAt: normalizeDate(firstText(block, ["published", "updated"])),
    source: source.name
  }));
}

export function dedupeItems(items) {
  const seenUrls = new Set();
  const seenTitles = new Set();
  const deduped = [];

  for (const item of items) {
    const urlKey = canonicalUrlKey(item.link);
    const titleKey = normalizeTitleKey(item.title);
    if ((urlKey && seenUrls.has(urlKey)) || (titleKey && seenTitles.has(titleKey))) {
      continue;
    }
    if (urlKey) seenUrls.add(urlKey);
    if (titleKey) seenTitles.add(titleKey);
    deduped.push(item);
  }

  return deduped;
}

export function canonicalUrlKey(link = "") {
  try {
    const url = new URL(link);
    url.hash = "";
    url.pathname = url.pathname.replace(/\/+$/, "") || "/";
    for (const param of [...url.searchParams.keys()]) {
      if (param.toLowerCase().startsWith("utm_") || TRACKING_PARAMS.has(param.toLowerCase())) {
        url.searchParams.delete(param);
      }
    }
    return url.toString().toLowerCase();
  } catch {
    return "";
  }
}

function normalizeTitleKey(title = "") {
  return String(title)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

function extractBlocks(xml, tagName) {
  const expression = new RegExp(`<${escapeRegex(tagName)}\\b[^>]*>([\\s\\S]*?)<\\/${escapeRegex(tagName)}>`, "gi");
  return [...String(xml).matchAll(expression)].map((match) => match[1]);
}

function textFromTag(block, tagName) {
  const expression = new RegExp(`<${escapeRegex(tagName)}\\b[^>]*>([\\s\\S]*?)<\\/${escapeRegex(tagName)}>`, "i");
  const match = block.match(expression);
  return decodeEntities(match?.[1] || "");
}

function extractAtomLink(block) {
  const linkTags = [...block.matchAll(/<link\b([^>]*)\/?\s*>/gi)].map((match) => match[1]);
  if (!linkTags.length) return "";

  const alternate = linkTags.find((attrs) => /\brel=["']alternate["']/i.test(attrs) && /\bhref=["'][^"']+["']/i.test(attrs));
  const candidate = alternate || linkTags.find((attrs) => !/\brel=["'](?:enclosure|replies|self|edit)["']/i.test(attrs) && /\bhref=["'][^"']+["']/i.test(attrs)) || linkTags[0];
  const hrefMatch = candidate?.match(/\bhref=["']([^"']+)["']/i);
  return decodeEntities(hrefMatch?.[1] || "");
}

function firstText(block, tags) {
  for (const tag of tags) {
    const value = textFromTag(block, tag);
    if (value) return value;
  }
  return "";
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
