import { scan } from "../src/scanner.ts";
import { atLeast, rank, SEVERITY_ORDER } from "../src/severity.ts";
import type { Severity } from "../src/types.ts";

const args = [...Deno.args];

function takeOption(name: string): string | undefined {
  const eq = args.findIndex((arg) => arg.startsWith(`--${name}=`));
  if (eq >= 0) {
    const value = args[eq].slice(name.length + 3);
    args.splice(eq, 1);
    return value;
  }
  const index = args.indexOf(`--${name}`);
  if (index >= 0) {
    const value = args[index + 1];
    args.splice(index, 2);
    return value;
  }
  return undefined;
}

const format = takeOption("format") ?? "text";
const threshold = (takeOption("min-severity") ?? "low") as Severity;

if (!SEVERITY_ORDER.includes(threshold)) {
  console.error(`severidade inválida: ${threshold} (use ${SEVERITY_ORDER.join("|")})`);
  Deno.exit(2);
}

const file = args[0];
if (!file && Deno.stdin.isTerminal()) {
  console.error("uso: guard <arquivo> [--format=json] [--min-severity=high]");
  console.error("     ou: cat <arquivo> | guard");
  Deno.exit(2);
}

const text = file ? await Deno.readTextFile(file) : await new Response(Deno.stdin.readable).text();
const result = scan(text);
const relevant = result.findings.filter((finding) => atLeast(finding.severity, threshold));

if (format === "json") {
  console.log(JSON.stringify({ ...result, findings: relevant, threshold }, null, 2));
} else if (relevant.length === 0) {
  console.log(`✅ seguro: nenhum achado >= ${threshold}`);
} else {
  for (const finding of relevant) {
    console.log(`[${finding.severity.toUpperCase()}] ${finding.category} ${finding.ruleId}: ${finding.message}`);
    console.log(`    match: ${JSON.stringify(finding.match)} @${finding.index}`);
  }
  const worst = relevant.reduce(
    (best, finding) => (rank(finding.severity) > rank(best) ? finding.severity : best),
    "low" as Severity,
  );
  console.log(`\n${relevant.length} achado(s) — severidade máxima ${worst} — INSEGURO`);
}

if (relevant.length > 0) Deno.exit(1);
