import type { Severity } from "./types.ts";

export const SEVERITY_ORDER: readonly Severity[] = ["low", "medium", "high", "critical"];

export function rank(severity: Severity): number {
  return SEVERITY_ORDER.indexOf(severity);
}

export function maxSeverity(values: readonly Severity[]): Severity | null {
  if (values.length === 0) return null;
  return values.reduce((best, current) => (rank(current) > rank(best) ? current : best));
}

export function atLeast(severity: Severity, threshold: Severity): boolean {
  return rank(severity) >= rank(threshold);
}
