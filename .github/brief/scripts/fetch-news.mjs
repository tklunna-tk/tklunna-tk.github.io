import { readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { SOURCES } from "../src/lib/constants.js";
import { enrichNewsItem } from "../src/lib/classifier.js";
import { dedupeItems, isPromotionalEvent, parseFeed, stableId, truncateAtWord } from "../src/lib/feed-parser.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const projectRoot = join(__dirname, "..");
export const DEFAULT_OUTPUT_PATH = join(projectRoot, "public", "data", "news.json");
const MAX_ITEMS_PER_SOURCE = 25;
const MAX_TOTAL_ITEMS = 120;

export async function refreshNewsData({ outputPath = DEFAULT_OUTPUT_PATH, sources = SOURCES, fetchImpl = fetch } = {}) {
  const attemptedAt = new Date().toISOString();
  const referenceNow = Date.now();

  const results = await Promise.all(sources.map((source) => fetchSource(source, { fetchImpl, referenceNow })));
  const sourceHealth = results.map((result) => result.health);
  const successfulSourceCount = sourceHealth.filter((entry) => entry.status === "ok").length;
  const failedSourceCount = sourceHealth.length - successfulSourceCount;

  const collected = results.flatMap((result) => result.items).filter((item) => item.title && item.link);
  const deduped = dedupeItems(collected)
    .sort((a, b) => new Date(b.publishedAt) - new Date(a.publishedAt))
    .slice(0, MAX_TOTAL_ITEMS);

  if (deduped.length === 0) {
    const previous = await readPreviousPayload(outputPath);
    const previousItems = Array.isArray(previous?.items) ? previous.items : [];
    if (previousItems.length > 0) {
      const preservedPayload = {
        ...previous,
        sourceCount: sources.length,
        itemCount: previousItems.length,
        lastRefreshAttemptAt: attemptedAt,
        sourceHealth,
        refreshStatus: {
          state: "failed",
          message: "The configured feeds could not be reached during the latest refresh, so this view is displaying the last saved dataset.",
          successfulSourceCount,
          failedSourceCount
        }
      };

      await writeFile(outputPath, `${JSON.stringify(preservedPayload, null, 2)}\n`, "utf8");
      return {
        status: "failed",
        preserved: true,
        itemCount: previousItems.length,
        successfulSourceCount,
        failedSourceCount,
        payload: preservedPayload
      };
    }
  }

  const refreshState = failedSourceCount === 0 ? "success" : successfulSourceCount > 0 ? "partial" : "failed";
  const message =
    refreshState === "success"
      ? `Dashboard data refreshed from all ${successfulSourceCount} configured feeds.`
      : refreshState === "partial"
        ? `Refreshed from ${successfulSourceCount} of ${sources.length} feeds (${failedSourceCount} source${failedSourceCount === 1 ? "" : "s"} unavailable).`
        : "No feed items could be collected.";

  const payload = {
    generatedAt: attemptedAt,
    lastRefreshAttemptAt: attemptedAt,
    refreshStatus: {
      state: refreshState,
      message,
      successfulSourceCount,
      failedSourceCount
    },
    sourceCount: sources.length,
    itemCount: deduped.length,
    sourceHealth,
    items: deduped
  };

  await writeFile(outputPath, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
  return {
    status: refreshState,
    preserved: false,
    itemCount: deduped.length,
    successfulSourceCount,
    failedSourceCount,
    payload
  };
}

async function readPreviousPayload(outputPath) {
  try {
    return JSON.parse(await readFile(outputPath, "utf8"));
  } catch {
    return null;
  }
}

async function fetchSource(source, { fetchImpl, referenceNow }) {
  const startedAt = Date.now();
  try {
    const response = await fetchImpl(source.url, {
      headers: {
        "user-agent": "DailyNewsDashboard/2.0 (+executive leadership briefing)",
        accept: "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.5"
      },
      signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText}`.trim());
    }

    const xml = await response.text();
    const parsed = parseFeed(xml, source)
      .filter((item) => item.title && item.link && !isPromotionalEvent(item.title))
      .slice(0, MAX_ITEMS_PER_SOURCE);

    const enriched = parsed.map((item) =>
      enrichNewsItem(
        {
          id: stableId(`${source.name}-${item.link || item.title}`),
          title: item.title,
          summary: truncateAtWord(item.rawSummary, 260),
          excerpt: truncateAtWord(item.rawSummary, 760),
          source: source.name,
          publishedAt: item.publishedAt,
          link: item.link
        },
        source,
        referenceNow
      )
    );

    return {
      items: enriched,
      health: {
        name: source.name,
        url: source.url,
        defaultCategory: source.defaultCategory,
        status: "ok",
        itemCount: enriched.length,
        durationMs: Date.now() - startedAt
      }
    };
  } catch (error) {
    console.warn(`Skipping ${source.name}: ${error.message}`);
    return {
      items: [],
      health: {
        name: source.name,
        url: source.url,
        defaultCategory: source.defaultCategory,
        status: "error",
        itemCount: 0,
        durationMs: Date.now() - startedAt,
        error: error.message
      }
    };
  }
}

const isDirectExecution = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;

if (isDirectExecution) {
  refreshNewsData()
    .then((result) => {
      if (result.preserved) {
        console.warn(`No feed items were collected. Preserving existing dashboard data with ${result.itemCount} items.`);
      } else {
        console.log(
          `Wrote ${result.itemCount} news items (${result.successfulSourceCount}/${result.successfulSourceCount + result.failedSourceCount} sources succeeded) to ${DEFAULT_OUTPUT_PATH}`
        );
      }
    })
    .catch((error) => {
      console.error(error);
      process.exitCode = 1;
    });
}
