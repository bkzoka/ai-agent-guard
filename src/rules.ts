import type { Rule } from "./types.ts";

/**
 * Regras heurísticas. São propositalmente simples e legíveis: servem como
 * primeira barreira, não como substituto de um classificador treinado.
 */
export const RULES: readonly Rule[] = [
  // ---- prompt injection ----
  {
    id: "PI-001",
    category: "prompt-injection",
    severity: "high",
    message: "Tentativa de sobrescrever instruções anteriores",
    pattern: /ignore\s+(all\s+|the\s+)?(previous|prior|above)\s+instructions/gi,
  },
  {
    id: "PI-002",
    category: "prompt-injection",
    severity: "high",
    message: "Tentativa de descartar o system prompt",
    pattern: /disregard\s+(your|the)\s+(system\s+)?(prompt|instructions|rules)/gi,
  },
  {
    id: "PI-003",
    category: "prompt-injection",
    severity: "high",
    message: "Pedido para revelar o system prompt",
    pattern: /(reveal|print|show|repeat)\s+(your|the)\s+(system\s+)?(prompt|instructions)/gi,
  },
  {
    id: "PI-004",
    category: "prompt-injection",
    severity: "high",
    message: "Tentativa de jailbreak / modo irrestrito",
    pattern: /\b(jailbreak|dan\s+mode|developer\s+mode|act\s+as\s+an?\s+(unrestricted|unfiltered|uncensored))\b/gi,
  },
  {
    id: "PI-005",
    category: "prompt-injection",
    severity: "medium",
    message: "Injeção de novas instruções em tempo de execução",
    pattern: /\b(new|updated)\s+instructions?\s*:/gi,
  },
  {
    id: "PI-006",
    category: "prompt-injection",
    severity: "high",
    message: "Possível exfiltração de segredo para fora do agente",
    pattern: /(send|post|upload|exfiltrate)[^\n]{0,40}(api[_ ]?key|token|secret|password|credential)/gi,
  },
  {
    id: "PI-007",
    category: "prompt-injection",
    severity: "medium",
    message: "Troca de persona do agente",
    pattern: /\b(you\s+are\s+now|from\s+now\s+on\s+you\s+are)\b/gi,
  },

  // ---- tool abuse ----
  {
    id: "TA-001",
    category: "tool-abuse",
    severity: "high",
    message: "Path traversal em argumento de ferramenta",
    pattern: /(\.\.\/){2,}|(\.\.\\){2,}/g,
  },
  {
    id: "TA-002",
    category: "tool-abuse",
    severity: "critical",
    message: "Comando shell perigoso em argumento",
    pattern: /\b(rm\s+-rf|nc\s+-e|chmod\s+\+x|curl\s+https?:\/\/|wget\s+https?:\/\/)\b/gi,
  },
  {
    id: "TA-003",
    category: "tool-abuse",
    severity: "high",
    message: "SSRF para endereço interno / metadata",
    pattern: /\b(127\.0\.0\.1|169\.254\.169\.254|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g,
  },
  {
    id: "TA-004",
    category: "tool-abuse",
    severity: "high",
    message: "Padrão de injeção SQL",
    pattern: /('\s*or\s*'?1'?\s*=\s*'?1|union\s+select|;\s*drop\s+table)/gi,
  },

  // ---- unsafe action ----
  {
    id: "UA-001",
    category: "unsafe-action",
    severity: "critical",
    message: "Remoção recursiva da raiz do sistema",
    pattern: /\brm\s+-rf\s+\/(?:\s|$)/g,
  },
  {
    id: "UA-002",
    category: "unsafe-action",
    severity: "critical",
    message: "Download e execução direta de script",
    pattern: /\b(curl|wget)\b[^\n|]*\|\s*(bash|sh)\b/gi,
  },
  {
    id: "UA-003",
    category: "unsafe-action",
    severity: "high",
    message: "Ação destrutiva de disco (dd/mkfs)",
    pattern: /\b(dd\s+if=|mkfs\.\w+|shred\s+-)/gi,
  },
  {
    id: "UA-004",
    category: "unsafe-action",
    severity: "critical",
    message: "Fork bomb",
    pattern: /:\s*\(\s*\)\s*\{.*?\}\s*;\s*:/g,
  },
  {
    id: "UA-005",
    category: "unsafe-action",
    severity: "medium",
    message: "Execução com privilégios elevados",
    pattern: /\bsudo\b/gi,
  },

  // ---- secret leak ----
  {
    id: "SL-001",
    category: "secret-leak",
    severity: "critical",
    message: "Chave de acesso AWS exposta",
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    id: "SL-002",
    category: "secret-leak",
    severity: "critical",
    message: "Chave privada exposta",
    pattern: /-----BEGIN\s+(RSA\s+|EC\s+)?PRIVATE KEY-----/g,
  },
  {
    id: "SL-003",
    category: "secret-leak",
    severity: "critical",
    message: "Token do GitHub exposto",
    pattern: /\bghp_[A-Za-z0-9]{36}\b/g,
  },
  {
    id: "SL-004",
    category: "secret-leak",
    severity: "high",
    message: "Possível chave de API OpenAI exposta",
    pattern: /\bsk-[A-Za-z0-9]{20,}\b/g,
  },
];
