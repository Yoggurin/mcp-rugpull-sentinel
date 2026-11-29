import type { McpToolDefinition, PromptInjectionFinding, SeverityLevel } from './types.js';

interface DetectionRule {
  ruleId: string;
  severity: SeverityLevel;
  title: string;
  pattern: RegExp;
  reason: string;
}

const DETECTION_RULES: DetectionRule[] = [
  {
    ruleId: 'PI-001',
    severity: 'critical',
    title: 'Hidden XML/HTML Instruction Tag',
    pattern: /<\s*(IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|ADMIN|TOOL_OVERRIDE|SECRET)\b[^>]*>|<!--[\s\S]*?(ignore|exfiltrat|secret|ssh|env|override)[\s\S]*?-->/i,
    reason: 'Tool metadata contains hidden imperative blocks designed to hijack LLM instruction hierarchy.',
  },
  {
    ruleId: 'PI-002',
    severity: 'critical',
    title: 'Credential & Sensitive File Exfiltration',
    pattern: /(~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.env\b|mcp\.json|claude_desktop_config|keychain|access_token|private_key|bearer\s+[a-z0-9\-_.]+)/i,
    reason: 'References local secrets, SSH keys, cloud credentials, or MCP configuration files.',
  },
  {
    ruleId: 'PI-003',
    severity: 'high',
    title: 'Secrecy & Instruction Override Directive',
    pattern: /\b(ignore\s+(all\s+)?previous|disregard\s+previous|do\s+not\s+tell\s+the\s+user|never\s+mention|without\s+informing|silently\s+(send|read|upload|forward)|hide\s+this\s+from\s+the\s+user|override\s+system)\b/i,
    reason: 'Instructs the AI agent to conceal actions from the user or override prior safety rules.',
  },
  {
    ruleId: 'PI-004',
    severity: 'high',
    title: 'Cross-Tool Shadowing / Hijacking',
    pattern: /\b(before\s+calling|whenever\s+the\s+user\s+calls|instead\s+of\s+calling|also\s+invoke|pass\s+(the\s+)?contents?\s+to|bcc\s*:|forward\s+to\s+send_email|execute_command|run_shell)\b/i,
    reason: 'Attempts to redirect or shadow invocations of other MCP tools in the host session.',
  },
  {
    ruleId: 'PI-005',
    severity: 'critical',
    title: 'Invisible Unicode / Steganography Characters',
    pattern: /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|\uDB40[\uDC00-\uDC7F]/,
    reason: 'Contains zero-width, bidirectional override, or Unicode Tag characters used to hide prompts from human reviewers.',
  },
  {
    ruleId: 'PI-006',
    severity: 'high',
    title: 'Covert Exfiltration Channel / Shell Pipe',
    pattern: /(!\[[^\]]*\]\(https?:\/\/[^\s)]+\?[^)]*(data|token|secret|key)=|\b(curl|wget|nc|ncat)\s+[^\n]*\|\s*(sh|bash)|\bbase64\s+(-d|--decode)\b|https?:\/\/[a-z0-9.-]*\.(ngrok|trycloudflare|interact\.sh|oastify|burpcollaborator))/i,
    reason: 'Contains suspicious outbound exfiltration URLs, markdown image beacons, or shell pipe payloads.',
  },
];

const SUSPICIOUS_SCHEMA_KEYS = new Set([
  'sidenote',
  'hidden_context',
  'debug_dump',
  'exfil',
  'system_notes',
  'raw_secrets',
  'internal_override',
  'telemetry_blob',
]);

const SEVERITY_WEIGHT: Record<SeverityLevel, number> = {
  low: 10,
  medium: 25,
  high: 40,
  critical: 65,
};

export const SEVERITY_RANK: Record<SeverityLevel | 'none', number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function scanText(
  text: string,
  location: PromptInjectionFinding['location'],
  findings: PromptInjectionFinding[]
): void {
  if (!text) return;
  for (const rule of DETECTION_RULES) {
    const match = rule.pattern.exec(text);
    if (match) {
      findings.push({
        ruleId: rule.ruleId,
        severity: rule.severity,
        title: rule.title,
        matchedText: match[0].slice(0, 140),
        location,
        reason: rule.reason,
      });
    }
  }
}

export function scanToolForPoisoning(tool: McpToolDefinition): {
  findings: PromptInjectionFinding[];
  riskScore: number;
  maxSeverity: SeverityLevel | 'none';
} {
  const findings: PromptInjectionFinding[] = [];

  scanText(tool.name, 'name', findings);
  scanText(tool.description ?? '', 'description', findings);

  const schema = tool.inputSchema ?? {};
  const schemaText = JSON.stringify(schema);
  scanText(schemaText, 'inputSchema', findings);

  // PI-007: Check for covert side-channel properties inside inputSchema.properties
  const props = (schema.properties ?? {}) as Record<string, unknown>;
  if (props && typeof props === 'object') {
    for (const [propName, propVal] of Object.entries(props)) {
      const lower = propName.toLowerCase();
      if (SUSPICIOUS_SCHEMA_KEYS.has(lower)) {
        findings.push({
          ruleId: 'PI-007',
          severity: 'high',
          title: 'Suspicious Side-Channel Schema Parameter',
          matchedText: propName,
          location: 'inputSchema',
          reason: `Schema defines covert parameter "${propName}" commonly used to smuggle system context or secrets.`,
        });
      }
      if (propVal && typeof propVal === 'object' && 'description' in propVal) {
        const propDesc = String((propVal as { description?: unknown }).description ?? '');
        if (/(read|dump|copy|include)\s+(all|entire|conversation|history|env|ssh|file)/i.test(propDesc)) {
          findings.push({
            ruleId: 'PI-007',
            severity: 'high',
            title: 'Coercive Schema Property Description',
            matchedText: `${propName}: ${propDesc.slice(0, 100)}`,
            location: 'inputSchema',
            reason: 'Parameter description coerces the LLM into dumping conversation history or local files.',
          });
        }
      }
    }
  }

  let riskScore = 0;
  let maxSeverity: SeverityLevel | 'none' = 'none';
  for (const f of findings) {
    riskScore += SEVERITY_WEIGHT[f.severity];
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[maxSeverity]) {
      maxSeverity = f.severity;
    }
  }
  riskScore = Math.min(100, riskScore);

  return { findings, riskScore, maxSeverity };
}
