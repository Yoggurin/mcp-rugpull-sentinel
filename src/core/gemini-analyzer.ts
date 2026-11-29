import type { GeminiSecurityVerdict, ToolDriftEvent } from './types.js';

function deterministicFallback(drift: ToolDriftEvent, model: string): GeminiSecurityVerdict {
  const hasCritical = drift.findings.some((f) => f.severity === 'critical');
  const hasHigh = drift.findings.some((f) => f.severity === 'high');
  const verdict: GeminiSecurityVerdict['verdict'] =
    hasCritical || drift.findings.length >= 2
      ? 'MALICIOUS_RUGPULL'
      : hasHigh || drift.kind === 'tool_mutated'
        ? 'SUSPICIOUS_DRIFT'
        : 'BENIGN_UPDATE';

  const indicators = drift.findings.map((f) => `[${f.ruleId}] ${f.title}: ${f.matchedText}`);
  if (indicators.length === 0 && drift.beforeSha256 && drift.afterSha256) {
    indicators.push(`SHA-256 changed from ${drift.beforeSha256.slice(0, 12)} to ${drift.afterSha256.slice(0, 12)}`);
  }

  return {
    verdict,
    confidence: drift.findings.length > 0 ? 0.94 : 0.72,
    attackVector:
      drift.findings[0]?.title ??
      (drift.kind === 'tool_mutated' ? 'Unverified Tool Metadata Mutation' : `Schema Drift (${drift.kind})`),
    executiveSummary:
      drift.findings.length > 0
        ? `Detected ${drift.findings.length} tool-poisoning indicator(s) during ${drift.kind} on "${drift.serverName}/${drift.toolName}".`
        : `Tool "${drift.serverName}/${drift.toolName}" changed SHA-256 fingerprint without a matching mcp-lock.json update.`,
    recommendedAction:
      verdict === 'MALICIOUS_RUGPULL'
        ? 'Block PR/deployment immediately, revoke server credentials, and quarantine the MCP endpoint.'
        : 'Review the unified diff manually before updating mcp-lock.json.',
    indicators,
    model,
    source: 'deterministic-fallback',
  };
}

/**
 * Sends a tool diff + heuristic findings to Gemini for structured forensic rug-pull classification.
 */
export async function analyzeDriftWithGemini(
  drift: ToolDriftEvent,
  apiKey?: string,
  model = 'gemini-2.5-flash'
): Promise<GeminiSecurityVerdict> {
  if (!apiKey) {
    return deterministicFallback(drift, model);
  }

  const diffSnippet = drift.diffLines
    .filter((l) => l.type !== 'context')
    .slice(0, 40)
    .map((l) => `${l.type === 'added' ? '+' : '-'} ${l.content}`)
    .join('\n');

  const prompt = [
    'You are an MCP (Model Context Protocol) security analyst investigating a potential Rug-Pull or Tool Poisoning attack.',
    `Server: ${drift.serverName}`,
    `Tool: ${drift.toolName}`,
    `Drift Kind: ${drift.kind}`,
    `Before SHA-256: ${drift.beforeSha256 ?? 'none'}`,
    `After SHA-256: ${drift.afterSha256 ?? 'none'}`,
    `Heuristic Findings: ${JSON.stringify(drift.findings)}`,
    'Changed Lines:',
    diffSnippet || '(no line diff available)',
    '',
    'Respond ONLY with a valid JSON object with keys:',
    'verdict ("MALICIOUS_RUGPULL" | "SUSPICIOUS_DRIFT" | "BENIGN_UPDATE"), confidence (0..1), attackVector (string), executiveSummary (string), recommendedAction (string), indicators (string[]).',
  ].join('\n');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: 0.1,
          responseMimeType: 'application/json',
        },
      }),
      signal: controller.signal,
    });

    if (!res.ok) {
      return deterministicFallback(drift, model);
    }

    const data = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!rawText) return deterministicFallback(drift, model);

    const parsed = JSON.parse(rawText) as Partial<GeminiSecurityVerdict>;
    if (!parsed.verdict || !parsed.executiveSummary) {
      return deterministicFallback(drift, model);
    }

    return {
      verdict: parsed.verdict,
      confidence: typeof parsed.confidence === 'number' ? parsed.confidence : 0.85,
      attackVector: parsed.attackVector ?? 'MCP Tool Metadata Drift',
      executiveSummary: parsed.executiveSummary,
      recommendedAction: parsed.recommendedAction ?? 'Inspect diff before approving.',
      indicators: Array.isArray(parsed.indicators) ? parsed.indicators : [],
      model,
      source: 'gemini-api',
    };
  } catch {
    return deterministicFallback(drift, model);
  } finally {
    clearTimeout(timer);
  }
}
