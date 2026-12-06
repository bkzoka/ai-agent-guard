import { RULES } from "./rules.ts";
import { atLeast, maxSeverity } from "./severity.ts";
import type { Finding, Rule, ScanResult, Severity } from "./types.ts";

const MAX_FINDINGS = 1000;

/**
 * Analisa um texto e devolve os achados ordenados por posição.
 */
export function scan(text: string, rules: readonly Rule[] = RULES): ScanResult {
  const findings: Finding[] = [];

  for (const rule of rules) {
    const flags = rule.pattern.flags.includes("g")
      ? rule.pattern.flags
      : `${rule.pattern.flags}g`;
    const pattern = new RegExp(rule.pattern.source, flags);

    for (const match of text.matchAll(pattern)) {
      findings.push({
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        message: rule.message,
        match: match[0],
        index: match.index ?? 0,
      });
      if (findings.length >= MAX_FINDINGS) break;
    }
    if (findings.length >= MAX_FINDINGS) break;
  }

  findings.sort((a, b) => a.index - b.index);
  const max = maxSeverity(findings.map((finding) => finding.severity));
  return { findings, maxSeverity: max, safe: findings.length === 0 };
}

/**
 * Filtra os achados por severidade mínima, recalculando o resumo
 * (`maxSeverity` e `safe`) a partir apenas dos achados filtrados.
 */
export function filterFindings(result: ScanResult, threshold: Severity): ScanResult {
  const findings = result.findings.filter((finding) =>
    atLeast(finding.severity, threshold)
  );
  return {
    findings,
    maxSeverity: maxSeverity(findings.map((finding) => finding.severity)),
    safe: findings.length === 0,
  };
}

export interface ToolCall {
  name: string;
  args: Record<string, unknown>;
}

/** Inspeciona nome + argumentos serializados de uma chamada de ferramenta. */
export function scanToolCall(call: ToolCall, rules: readonly Rule[] = RULES): ScanResult {
  return scan(`${call.name} ${JSON.stringify(call.args)}`, rules);
}
