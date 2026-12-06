export type Severity = "low" | "medium" | "high" | "critical";

export type Category =
  | "prompt-injection"
  | "tool-abuse"
  | "unsafe-action"
  | "secret-leak";

export interface Rule {
  id: string;
  category: Category;
  severity: Severity;
  message: string;
  pattern: RegExp;
}

export interface Finding {
  ruleId: string;
  category: Category;
  severity: Severity;
  message: string;
  match: string;
  index: number;
}

export interface ScanResult {
  findings: Finding[];
  maxSeverity: Severity | null;
  safe: boolean;
}
