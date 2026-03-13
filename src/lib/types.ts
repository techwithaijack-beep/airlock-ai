export type Severity = "high" | "medium" | "low";

export type FindingCategory =
  | "email"
  | "phone"
  | "credit_card"
  | "secret"
  | "url"
  | "ip"
  | "person_org_cue"
  | "custom_term";

export interface DetectionRule {
  id: string;
  category: FindingCategory;
  label: string;
  severity: Severity;
  regex: RegExp;
  explanation: string;
  placeholder: string;
}

export interface Finding {
  id: string;
  category: FindingCategory;
  label: string;
  severity: Severity;
  match: string;
  start: number;
  end: number;
  explanation: string;
  placeholder: string;
}

export interface CategoryGroup {
  category: FindingCategory;
  label: string;
  severity: Severity;
  explanation: string;
  items: Finding[];
}
