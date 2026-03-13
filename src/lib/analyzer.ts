import { CategoryGroup, DetectionRule, Finding, FindingCategory, Severity } from "./types";

const categoryLabels: Record<FindingCategory, string> = {
  email: "Email Addresses",
  phone: "Phone Numbers",
  credit_card: "Card-Like Strings",
  secret: "Secrets & API Tokens",
  url: "URLs",
  ip: "IP Addresses",
  person_org_cue: "People / Organization Cues",
  custom_term: "Custom High-Risk Terms"
};

const categoryExplanations: Record<FindingCategory, string> = {
  email: "Direct identifiers that can expose personal or business contacts.",
  phone: "Direct contact details that should rarely be shared with models.",
  credit_card: "Potential payment data detected with pattern + checksum heuristics.",
  secret: "Likely credentials and tokens that should never leave trusted boundaries.",
  url: "Links can leak internal paths, query params, and tenant identifiers.",
  ip: "Network identifiers may reveal internal architecture.",
  person_org_cue: "Heuristic entity cues that may expose identity or company context.",
  custom_term: "User-defined terms treated as sensitive by policy."
};

const severityRank: Record<Severity, number> = {
  high: 3,
  medium: 2,
  low: 1
};

const baseRules: DetectionRule[] = [
  {
    id: "email",
    category: "email",
    label: "Email address",
    severity: "high",
    regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
    explanation: "Email addresses are direct personal or business identifiers.",
    placeholder: "[REDACTED_EMAIL]"
  },
  {
    id: "phone",
    category: "phone",
    label: "Phone number",
    severity: "high",
    regex: /\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b/g,
    explanation: "Phone numbers can directly identify or target individuals.",
    placeholder: "[REDACTED_PHONE]"
  },
  {
    id: "credit-card",
    category: "credit_card",
    label: "Credit card-like sequence",
    severity: "high",
    regex: /\b(?:\d[ -]?){13,19}\b/g,
    explanation: "Possible payment card sequence. Checksum validated when possible.",
    placeholder: "[REDACTED_PAYMENT]"
  },
  {
    id: "secret-keyword-value",
    category: "secret",
    label: "Credential assignment",
    severity: "high",
    regex: /\b(?:api[_-]?key|secret|token|passwd|password|private[_-]?key)\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{8,}["']?/gi,
    explanation: "Text looks like a key/value credential assignment.",
    placeholder: "[REDACTED_SECRET]"
  },
  {
    id: "secret-known-prefix",
    category: "secret",
    label: "Known token format",
    severity: "high",
    regex: /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{20,})\b/g,
    explanation: "String matches a common API token/provider prefix.",
    placeholder: "[REDACTED_SECRET]"
  },
  {
    id: "url",
    category: "url",
    label: "URL",
    severity: "medium",
    regex: /\bhttps?:\/\/[^\s<>"')]+/gi,
    explanation: "URLs can reveal internal endpoints, resources, and query data.",
    placeholder: "[REDACTED_URL]"
  },
  {
    id: "ip",
    category: "ip",
    label: "IPv4 address",
    severity: "medium",
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
    explanation: "IP addresses can expose infrastructure details.",
    placeholder: "[REDACTED_IP]"
  },
  {
    id: "person-org-cue",
    category: "person_org_cue",
    label: "Name/organization cue",
    severity: "low",
    regex: /\b(?:customer|client|employee|manager|contact|company|organization|org)\s*:\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,3})/g,
    explanation: "Heuristic cue suggests a named person or organization field.",
    placeholder: "[REDACTED_ENTITY]"
  }
];

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function luhnCheck(value: string): boolean {
  const digits = value.replace(/[^\d]/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function scoreSecretLike(value: string): boolean {
  const compact = value.replace(/\s+/g, "");
  const longRandomish = /[A-Za-z0-9_\-]{24,}/.test(compact);
  const hasMix = /[A-Z]/.test(compact) && /[a-z]/.test(compact) && /\d/.test(compact);
  return compact.length >= 20 && (longRandomish || hasMix);
}

function buildRules(customTerms: string[]): DetectionRule[] {
  const cleanTerms = customTerms
    .map((term) => term.trim())
    .filter((term) => term.length >= 2);

  if (!cleanTerms.length) return baseRules;

  const termPattern = cleanTerms.map((term) => escapeRegExp(term)).join("|");
  const customRule: DetectionRule = {
    id: "custom-terms",
    category: "custom_term",
    label: "Custom high-risk term",
    severity: "high",
    regex: new RegExp(`\\b(?:${termPattern})\\b`, "gi"),
    explanation: "Matched a user-specified high-risk keyword.",
    placeholder: "[REDACTED_TERM]"
  };

  return [...baseRules, customRule];
}

function collectMatches(rule: DetectionRule, text: string): Finding[] {
  const matches: Finding[] = [];
  const regex = new RegExp(rule.regex.source, rule.regex.flags);
  for (const match of text.matchAll(regex)) {
    const value = match[0];
    const start = match.index;
    if (start === undefined) continue;
    const end = start + value.length;
    if (rule.category === "credit_card" && !luhnCheck(value)) continue;
    if (rule.category === "secret" && !scoreSecretLike(value)) continue;

    matches.push({
      id: `${rule.id}:${start}:${end}`,
      category: rule.category,
      label: rule.label,
      severity: rule.severity,
      match: value,
      start,
      end,
      explanation: rule.explanation,
      placeholder: rule.placeholder
    });
  }
  return matches;
}

function removeOverlaps(findings: Finding[]): Finding[] {
  const sorted = [...findings].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    if (a.end !== b.end) return b.end - a.end;
    return severityRank[b.severity] - severityRank[a.severity];
  });

  const result: Finding[] = [];
  for (const current of sorted) {
    const intersects = result.some((existing) => {
      const overlap = current.start < existing.end && existing.start < current.end;
      if (!overlap) return false;
      if (current.start === existing.start && current.end === existing.end) {
        return severityRank[current.severity] <= severityRank[existing.severity];
      }
      return true;
    });
    if (!intersects) result.push(current);
  }
  return result.sort((a, b) => a.start - b.start);
}

export function analyzeText(text: string, customTerms: string[]): Finding[] {
  if (!text.trim()) return [];
  const rules = buildRules(customTerms);
  const findings = rules.flatMap((rule) => collectMatches(rule, text));
  return removeOverlaps(findings);
}

export function groupFindings(findings: Finding[]): CategoryGroup[] {
  const map = new Map<FindingCategory, Finding[]>();
  for (const finding of findings) {
    const bucket = map.get(finding.category) ?? [];
    bucket.push(finding);
    map.set(finding.category, bucket);
  }

  return Array.from(map.entries())
    .map(([category, items]) => ({
      category,
      label: categoryLabels[category],
      severity: items.reduce<Severity>((highest, item) =>
        severityRank[item.severity] > severityRank[highest] ? item.severity : highest
      , "low"),
      explanation: categoryExplanations[category],
      items
    }))
    .sort((a, b) => severityRank[b.severity] - severityRank[a.severity] || b.items.length - a.items.length);
}

export function sanitizeText(text: string, findings: Finding[]): string {
  if (!findings.length) return text;
  let cursor = 0;
  const chunks: string[] = [];
  for (const finding of findings) {
    chunks.push(text.slice(cursor, finding.start));
    chunks.push(finding.placeholder);
    cursor = finding.end;
  }
  chunks.push(text.slice(cursor));
  return chunks.join("");
}

export function severityLabel(severity: Severity): string {
  return severity[0].toUpperCase() + severity.slice(1);
}
