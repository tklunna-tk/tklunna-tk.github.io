import { CATEGORY_MAP, SEVERITY_WEIGHT, SOURCES } from "./constants.js";

const SOURCE_WEIGHT_BY_NAME = new Map(SOURCES.map((source) => [source.name.toLowerCase(), source.trustWeight || 8]));
const SOURCE_BY_NAME = new Map(SOURCES.map((source) => [source.name.toLowerCase(), source]));

const CVE_PATTERN = /\bCVE-\d{4}-\d{4,7}\b/gi;

const CATEGORY_SCORERS = [
  {
    category: CATEGORY_MAP.VULN,
    rules: [
      { pattern: /\bCVE-\d{4}-\d{4,7}\b/i, weight: 6 },
      { pattern: /\b(?:zero-day|0-day|kev|known exploited|actively exploited)\b/i, weight: 6 },
      { pattern: /\b(?:remote code execution|rce|privilege escalation|sql injection|xss|ssrf|buffer overflow|use-after-free|auth(?:entication)? bypass)\b/i, weight: 5 },
      { pattern: /\b(?:unpatched|vulnerability|vulnerabilities|security flaw|kernel flaw|patch tuesday|security update|exploit(?:ed|s|ing)?|cvss)\b/i, weight: 4 }
    ]
  },
  {
    category: CATEGORY_MAP.THREAT,
    rules: [
      { pattern: /\b(?:ransomware|infostealer|stealer|botnet|trojan|backdoor|rootkit|spyware|wiper|loader)\b/i, weight: 6 },
      { pattern: /\b(?:threat actor|apt\d*|nation-state|north korea|lazarus|shinyhunters|scattered spider|cybercrime|extortion)\b/i, weight: 5 },
      { pattern: /\b(?:malware|phishing|smishing|vishing|espionage|credential theft|malicious package|npm package|pypi|byovd|c2|command-and-control|proxy network)\b/i, weight: 4 },
      { pattern: /\b(?:campaign|compromised devices|hijacking|attackers?)\b/i, weight: 2 }
    ]
  },
  {
    category: CATEGORY_MAP.CLOUD,
    rules: [
      { pattern: /\b(?:aws|amazon web services|azure|microsoft entra|google cloud|gcp|kubernetes|k8s|docker|container security|cloud security)\b/i, weight: 5 },
      { pattern: /\b(?:iam|workload identity|cloud posture|cspm|cnapp|s3 bucket|serverless|multi-cloud|hybrid cloud|cloud infrastructure|saas security)\b/i, weight: 4 },
      { pattern: /\b(?:cloud)\b/i, weight: 2 }
    ]
  },
  {
    category: CATEGORY_MAP.PRIVACY,
    rules: [
      { pattern: /\b(?:data breach|breach notification|personal data|pii|data broker|surveillance|wiretap|tracking|privacy law)\b/i, weight: 5 },
      { pattern: /\b(?:gdpr|ccpa|cpra|hipaa|data protection|privacy|consent|biometric)\b/i, weight: 4 },
      { pattern: /\b(?:notifies customers|exposed records|leaked database|customer data)\b/i, weight: 4 }
    ]
  },
  {
    category: CATEGORY_MAP.COMPLIANCE,
    rules: [
      { pattern: /\b(?:nist|iso 27001|soc 2|fedramp|cmmc|nis2|dora|eu ai act|sec rule|cyber directive|executive order)\b/i, weight: 6 },
      { pattern: /\b(?:regulation|regulatory|compliance|framework|standard(?:s)?|governance|audit|legislation|mandate|fined|settlement)\b/i, weight: 4 },
      { pattern: /\b(?:policy|lawmakers|senate|congress|ftc|fcc|doj|regulators?)\b/i, weight: 2 }
    ]
  },
  {
    category: CATEGORY_MAP.AI,
    rules: [
      { pattern: /\b(?:openai|anthropic|deepmind|gemini|claude|chatgpt|copilot|llm|large language model|generative ai|ai agent|agentic ai)\b/i, weight: 5 },
      { pattern: /\b(?:artificial intelligence|machine learning|neural network|foundation model|ai model|prompt injection|deepfake|ai safety|ai governance)\b/i, weight: 5 },
      { pattern: /\b(?:gpu|ai compute|ai chip|inference|training data)\b/i, weight: 3 },
      { pattern: /\b(?:ai)\b/i, weight: 2 }
    ]
  },
  {
    category: CATEGORY_MAP.CYBERSECURITY,
    rules: [
      { pattern: /\b(?:cybersecurity|infosec|ciso|soc|zero trust|identity security|mfa|passkey|encryption|post-quantum|endpoint security|edr|siem|xdr)\b/i, weight: 4 },
      { pattern: /\b(?:security operations|incident response|defense|cyber defense|devsecops|appsec)\b/i, weight: 3 }
    ]
  },
  {
    category: CATEGORY_MAP.IT,
    rules: [
      { pattern: /\b(?:windows 11|linux|macos|android|ios|hardware|tablet|laptop|smartphone|chip|cpu|data center|networking|browser|enterprise it|outage)\b/i, weight: 3 },
      { pattern: /\b(?:software update|productivity|workspace|operating system|infrastructure|firmware|device)\b/i, weight: 2 }
    ]
  }
];

const SEVERITY_RULES = [
  {
    severity: "critical",
    patterns: [
      /\b(?:actively exploited|under active attack|in-the-wild|exploited in the wild|cisa kev|added to (?:cisa )?kev|known exploited vulnerabilities?)\b/i,
      /\b(?:zero-day|0-day)\b[^.?!]{0,80}\b(?:exploit(?:ed|s|ing)?|flaw|vulnerability|attack|patch|active)\b/i,
      /\b(?:critical (?:flaw|vulnerability|bug|rce)|cvss\s*(?:9\.\d|10(?:\.0)?)|max(?:imum)?[- ]severity)\b/i,
      /\b(?:remote code execution|rce|gain root|root access|unauthenticated[^.?!]{0,40}bypass|auth(?:entication)? bypass)\b[^.?!]{0,80}\b(?:cve-\d{4}-\d{4,7}|flaw|vulnerability|exploit(?:ed|s|ing)?|patch|ransomware)\b/i,
      /\b(?:cve-\d{4}-\d{4,7}|exploits?)\b[^.?!]{0,80}\b(?:remote code execution|rce|root|critical|actively exploited|zero-day|0-day|kev)\b/i
    ],
    impact: "Immediate exposure review and remediation planning required, prioritizing internet-facing and business-critical assets."
  },
  {
    severity: "high",
    patterns: [
      /\b(?:cve-\d{4}-\d{4,7}|unpatched flaws?|unpatched vulnerability|security flaw|kernel flaw)\b/i,
      /\b(?:ransomware|data breach|supply[- ]chain (?:attack|compromise|breach|malware|exploit|credentials?)|malicious (?:npm|pypi|packages?)|steal (?:developer )?secrets|credential theft|backdoor|infostealer|botnet|apt\d*|nation-state|north korea)\b/i,
      /\b(?:compromised|hijacking|extortion|notifies customers|million infected|mass exploitation)\b/i
    ],
    impact: "Elevated risk to operations, identity controls, customer trust, incident response readiness, or third-party assurance."
  },
  {
    severity: "medium",
    patterns: [
      /\b(?:regulation|regulatory|compliance|privacy|gdpr|ccpa|sec rule|directive|nist|eu ai act|mandate|fined)\b/i,
      /\b(?:zero trust|identity security|iam|cloud security|aws|azure|google cloud|kubernetes|workload identity|encryption|post-quantum)\b/i,
      /\b(?:ai governance|ai agent|prompt injection|deepfake|openai|anthropic|generative ai|llm|ai safety)\b/i,
      /\b(?:phishing|malware|vulnerability|vulnerabilities|patch|security update|advisory)\b/i
    ],
    impact: null // Computed dynamically by category below
  }
];

const CATEGORY_IMPACTS = {
  [CATEGORY_MAP.VULN]: "Assess affected software inventory, prioritize patching, and validate compensating controls.",
  [CATEGORY_MAP.THREAT]: "Review detection rules, threat hunting telemetry, identity protections, and incident playbooks.",
  [CATEGORY_MAP.CLOUD]: "Validate cloud posture, privileged IAM permissions, workload identity, and audit logging coverage.",
  [CATEGORY_MAP.PRIVACY]: "Evaluate data protection obligations, customer notification workflows, and third-party data handling.",
  [CATEGORY_MAP.COMPLIANCE]: "Review governance obligations, policy alignment, control evidence, and reporting timelines.",
  [CATEGORY_MAP.AI]: "Assess AI governance, sensitive data handling, acceptable use policies, and vendor dependencies.",
  [CATEGORY_MAP.CYBERSECURITY]: "Review security architecture, control effectiveness, and team operational readiness.",
  [CATEGORY_MAP.IT]: "Monitor for operational, infrastructure planning, endpoint lifecycle, or vendor strategy implications."
};

const TOPIC_RULES = [
  ["Known Exploited Vulnerabilities", /\b(?:kev|known exploited|actively exploited)\b/i],
  ["Zero-Day & Critical Flaws", /\b(?:zero-day|0-day|remote code execution|\brce\b|gain root)\b/i],
  ["Vulnerability Management", /\b(?:cve-\d{4}-\d{4,7}|unpatched|vulnerability|vulnerabilities|security flaw|patch)\b/i],
  ["Ransomware & Extortion", /\b(?:ransomware|extortion)\b/i],
  ["Supply Chain & Malware", /\b(?:supply chain|malicious (?:npm|pypi)|npm package|malware|infostealer|botnet|trojan|backdoor)\b/i],
  ["Threat Intelligence", /\b(?:apt\d*|threat actor|nation-state|north korea|espionage|phishing|campaign)\b/i],
  ["Data Breach & Privacy", /\b(?:data breach|breach notification|personal data|privacy|gdpr|ccpa|surveillance)\b/i],
  ["AI Security & Governance", /\b(?:ai agent|prompt injection|deepfake|ai safety|ai governance|openai|anthropic|deepmind|llm|generative ai)\b/i],
  ["Cloud & Identity Security", /\b(?:cloud|aws|azure|google cloud|kubernetes|iam|identity security|zero trust)\b/i],
  ["Compliance & Regulation", /\b(?:regulation|regulatory|compliance|nist|sec rule|directive|eu ai act|framework|audit)\b/i]
];

export function extractCves(text = "") {
  const matches = String(text).match(CVE_PATTERN) || [];
  return [...new Set(matches.map((cve) => cve.toUpperCase()))].sort();
}

export function classifyCategory(title = "", summary = "", sourceName = "", fallbackCategory = "") {
  const titleText = String(title);
  const bodyText = String(summary);
  const scores = new Map();

  for (const scorer of CATEGORY_SCORERS) {
    let total = 0;
    for (const rule of scorer.rules) {
      if (rule.pattern.test(titleText)) {
        total += rule.weight * 1.6;
      } else if (rule.pattern.test(bodyText)) {
        total += rule.weight;
      }
    }
    if (total > 0) {
      scores.set(scorer.category, total);
    }
  }

  const sourceDefault = fallbackCategory || SOURCE_BY_NAME.get(sourceName.toLowerCase())?.defaultCategory || CATEGORY_MAP.IT;
  if (scores.size === 0) {
    return sourceDefault;
  }

  // Slight tie-breaker bonus for the source's primary domain
  if (scores.has(sourceDefault)) {
    scores.set(sourceDefault, scores.get(sourceDefault) + 1.25);
  }

  let bestCategory = sourceDefault;
  let bestScore = -1;
  for (const [category, score] of scores.entries()) {
    if (score > bestScore) {
      bestScore = score;
      bestCategory = category;
    }
  }

  return bestCategory;
}

export function assessSeverityAndImpact(title = "", summary = "", category = CATEGORY_MAP.IT, sourceName = "") {
  const combined = `${title} ${summary}`;
  const isCisa = sourceName.toLowerCase() === "cisa";

  for (const rule of SEVERITY_RULES) {
    const matched = rule.patterns.some((pattern) => pattern.test(combined));
    if (matched) {
      return {
        severity: rule.severity,
        impact: rule.impact || CATEGORY_IMPACTS[category] || CATEGORY_IMPACTS[CATEGORY_MAP.IT]
      };
    }
  }

  if (isCisa) {
    return {
      severity: "high",
      impact: "Federal cybersecurity advisory: verify applicability across enterprise assets and track required mitigations."
    };
  }

  return {
    severity: "low",
    impact: CATEGORY_IMPACTS[category] || "Monitor for relevance to technology strategy, security controls, vendor management, or operational resilience."
  };
}

export function inferTopic(title = "", summary = "", fallbackTopic = "") {
  const titleText = String(title);
  const combined = `${title} ${summary}`;

  for (const [topic, pattern] of TOPIC_RULES) {
    if (pattern.test(titleText)) return topic;
  }
  for (const [topic, pattern] of TOPIC_RULES) {
    if (pattern.test(combined)) return topic;
  }

  return fallbackTopic || "Technology News";
}

export function computePriorityScore({ severity = "low", source = "", cves = [], publishedAt = null, title = "", summary = "" }, referenceNow = Date.now()) {
  const severityBase = { critical: 68, high: 48, medium: 28, low: 12 }[severity] ?? 12;
  const sourceWeight = SOURCE_WEIGHT_BY_NAME.get(String(source).toLowerCase()) ?? 8;
  const cveBonus = Math.min(cves.length * 6, 12);

  const combined = `${title} ${summary}`;
  const activeBonus = /\b(?:actively exploited|cisa kev|zero-day|0-day)\b/i.test(combined) ? 10 : 0;

  let recencyBonus = 0;
  if (publishedAt) {
    const ageHours = Math.max(0, (referenceNow - new Date(publishedAt).getTime()) / 3_600_000);
    if (Number.isFinite(ageHours)) {
      if (ageHours <= 24) recencyBonus = 8;
      else if (ageHours <= 72) recencyBonus = 5;
      else if (ageHours <= 168) recencyBonus = 2;
    }
  }

  return Math.min(100, Math.round(severityBase + sourceWeight * 0.75 + cveBonus + activeBonus + recencyBonus));
}

export function enrichNewsItem(rawItem, sourceMeta = {}, referenceNow = Date.now()) {
  const sourceName = rawItem.source || sourceMeta.name || "Unknown Source";
  const title = rawItem.title || "";
  const summary = rawItem.summary || "";
  const excerpt = rawItem.excerpt || summary;
  const cves = extractCves(`${title} ${excerpt}`);
  const category = classifyCategory(title, excerpt, sourceName, sourceMeta.defaultCategory);
  const { severity, impact } = assessSeverityAndImpact(title, excerpt, category, sourceName);
  const topic = inferTopic(title, excerpt, sourceMeta.topicHint);
  const priorityScore = computePriorityScore(
    { severity, source: sourceName, cves, publishedAt: rawItem.publishedAt, title, summary: excerpt },
    referenceNow
  );

  return {
    id: rawItem.id,
    topic,
    title,
    summary,
    excerpt,
    source: sourceName,
    publishedAt: rawItem.publishedAt,
    category,
    link: rawItem.link,
    impact,
    severity,
    cves,
    priorityScore
  };
}

export function compareByPriority(a, b) {
  const scoreDiff = (b.priorityScore ?? SEVERITY_WEIGHT[b.severity] * 20) - (a.priorityScore ?? SEVERITY_WEIGHT[a.severity] * 20);
  if (scoreDiff !== 0) return scoreDiff;
  const sevDiff = (SEVERITY_WEIGHT[b.severity] || 0) - (SEVERITY_WEIGHT[a.severity] || 0);
  if (sevDiff !== 0) return sevDiff;
  return new Date(b.publishedAt) - new Date(a.publishedAt);
}
