export const CATEGORIES = Object.freeze([
  "Cybersecurity",
  "Artificial Intelligence",
  "Information Technology",
  "Cloud Security",
  "Data Privacy",
  "Threat Intelligence",
  "Vulnerabilities and Exploits",
  "Regulatory and Compliance Updates"
]);

export const CATEGORY_MAP = Object.freeze({
  CYBERSECURITY: "Cybersecurity",
  AI: "Artificial Intelligence",
  IT: "Information Technology",
  CLOUD: "Cloud Security",
  PRIVACY: "Data Privacy",
  THREAT: "Threat Intelligence",
  VULN: "Vulnerabilities and Exploits",
  COMPLIANCE: "Regulatory and Compliance Updates"
});

export const SEVERITIES = Object.freeze(["critical", "high", "medium", "low"]);

export const SEVERITY_WEIGHT = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
});

export const SOURCES = Object.freeze([
  {
    name: "CISA",
    url: "https://www.cisa.gov/news.xml",
    defaultCategory: CATEGORY_MAP.VULN,
    topicHint: "Cybersecurity Advisory",
    trustWeight: 18
  },
  {
    name: "NIST",
    url: "https://www.nist.gov/news-events/news/rss.xml",
    defaultCategory: CATEGORY_MAP.COMPLIANCE,
    topicHint: "Standards & Guidance",
    trustWeight: 14
  },
  {
    name: "Microsoft Security Blog",
    url: "https://www.microsoft.com/en-us/security/blog/feed/",
    defaultCategory: CATEGORY_MAP.CYBERSECURITY,
    topicHint: "Microsoft Security",
    trustWeight: 14
  },
  {
    name: "Google Cloud Blog",
    url: "https://cloud.google.com/blog/products/identity-security/rss",
    defaultCategory: CATEGORY_MAP.CLOUD,
    topicHint: "Google Cloud Security",
    trustWeight: 14
  },
  {
    name: "AWS Security Blog",
    url: "https://aws.amazon.com/blogs/security/feed/",
    defaultCategory: CATEGORY_MAP.CLOUD,
    topicHint: "AWS Security",
    trustWeight: 14
  },
  {
    name: "OpenAI",
    url: "https://openai.com/news/rss.xml",
    defaultCategory: CATEGORY_MAP.AI,
    topicHint: "OpenAI Update",
    trustWeight: 12
  },
  {
    name: "The Hacker News",
    url: "https://feeds.feedburner.com/TheHackersNews",
    defaultCategory: CATEGORY_MAP.THREAT,
    topicHint: "Threat Research",
    trustWeight: 10
  },
  {
    name: "BleepingComputer",
    url: "https://www.bleepingcomputer.com/feed/",
    defaultCategory: CATEGORY_MAP.CYBERSECURITY,
    topicHint: "Security News",
    trustWeight: 10
  },
  {
    name: "Dark Reading",
    url: "https://www.darkreading.com/rss.xml",
    defaultCategory: CATEGORY_MAP.CYBERSECURITY,
    topicHint: "Security Analysis",
    trustWeight: 10
  },
  {
    name: "KrebsOnSecurity",
    url: "https://krebsonsecurity.com/feed/",
    defaultCategory: CATEGORY_MAP.THREAT,
    topicHint: "Cybercrime Investigation",
    trustWeight: 14
  },
  {
    name: "The Verge",
    url: "https://www.theverge.com/rss/index.xml",
    defaultCategory: CATEGORY_MAP.IT,
    topicHint: "Technology News",
    trustWeight: 6
  },
  {
    name: "WIRED AI",
    url: "https://www.wired.com/feed/tag/ai/latest/rss",
    defaultCategory: CATEGORY_MAP.AI,
    topicHint: "AI News",
    trustWeight: 8
  }
]);
