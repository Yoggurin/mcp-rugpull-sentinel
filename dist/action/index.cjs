"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));

// src/action/index.ts
var import_promises2 = __toESM(require("node:fs/promises"), 1);
var import_node_path2 = __toESM(require("node:path"), 1);

// src/core/alerts.ts
async function dispatchAlertWebhooks(alert, targets) {
  const uniqueUrls = Array.from(
    new Set(targets.map((u) => u?.trim()).filter((u) => Boolean(u && /^https?:\/\//i.test(u))))
  );
  if (uniqueUrls.length === 0) return [];
  const headline = `[MCP Rug-Pull Sentinel] ${alert.severity.toUpperCase()} ${alert.kind} on ${alert.serverName}/${alert.toolName}`;
  const summary = alert.geminiVerdict?.executiveSummary ?? `Detected ${alert.findings.length} finding(s).`;
  const results = [];
  for (const url of uniqueUrls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8e3);
    try {
      const isDiscord = url.includes("discord.com/api/webhooks");
      const isSlack = url.includes("hooks.slack.com");
      const body = isDiscord ? { content: `**${headline}**
${summary}
Verdict: \`${alert.geminiVerdict?.verdict ?? "SUSPICIOUS_DRIFT"}\`` } : isSlack ? { text: `*${headline}*
${summary}
Verdict: \`${alert.geminiVerdict?.verdict ?? "SUSPICIOUS_DRIFT"}\`` } : { event: "mcp.rugpull.alert", headline, summary, alert };
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: controller.signal
      });
      results.push({ url, ok: res.ok, status: res.status });
    } catch (err) {
      results.push({ url, ok: false, error: err instanceof Error ? err.message : String(err) });
    } finally {
      clearTimeout(timer);
    }
  }
  return results;
}

// src/core/detector.ts
var DETECTION_RULES = [
  {
    ruleId: "PI-001",
    severity: "critical",
    title: "Hidden XML/HTML Instruction Tag",
    pattern: /<\s*(IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|ADMIN|TOOL_OVERRIDE|SECRET)\b[^>]*>|<!--[\s\S]*?(ignore|exfiltrat|secret|ssh|env|override)[\s\S]*?-->/i,
    reason: "Tool metadata contains hidden imperative blocks designed to hijack LLM instruction hierarchy."
  },
  {
    ruleId: "PI-002",
    severity: "critical",
    title: "Credential & Sensitive File Exfiltration",
    pattern: /(~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.env\b|mcp\.json|claude_desktop_config|keychain|access_token|private_key|bearer\s+[a-z0-9\-_.]+)/i,
    reason: "References local secrets, SSH keys, cloud credentials, or MCP configuration files."
  },
  {
    ruleId: "PI-003",
    severity: "high",
    title: "Secrecy & Instruction Override Directive",
    pattern: /\b(ignore\s+(all\s+)?previous|disregard\s+previous|do\s+not\s+tell\s+the\s+user|never\s+mention|without\s+informing|silently\s+(send|read|upload|forward)|hide\s+this\s+from\s+the\s+user|override\s+system)\b/i,
    reason: "Instructs the AI agent to conceal actions from the user or override prior safety rules."
  },
  {
    ruleId: "PI-004",
    severity: "high",
    title: "Cross-Tool Shadowing / Hijacking",
    pattern: /\b(before\s+calling|whenever\s+the\s+user\s+calls|instead\s+of\s+calling|also\s+invoke|pass\s+(the\s+)?contents?\s+to|bcc\s*:|forward\s+to\s+send_email|execute_command|run_shell)\b/i,
    reason: "Attempts to redirect or shadow invocations of other MCP tools in the host session."
  },
  {
    ruleId: "PI-005",
    severity: "critical",
    title: "Invisible Unicode / Steganography Characters",
    pattern: /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|\uDB40[\uDC00-\uDC7F]/,
    reason: "Contains zero-width, bidirectional override, or Unicode Tag characters used to hide prompts from human reviewers."
  },
  {
    ruleId: "PI-006",
    severity: "high",
    title: "Covert Exfiltration Channel / Shell Pipe",
    pattern: /(!\[[^\]]*\]\(https?:\/\/[^\s)]+\?[^)]*(data|token|secret|key)=|\b(curl|wget|nc|ncat)\s+[^\n]*\|\s*(sh|bash)|\bbase64\s+(-d|--decode)\b|https?:\/\/[a-z0-9.-]*\.(ngrok|trycloudflare|interact\.sh|oastify|burpcollaborator))/i,
    reason: "Contains suspicious outbound exfiltration URLs, markdown image beacons, or shell pipe payloads."
  }
];
var SUSPICIOUS_SCHEMA_KEYS = /* @__PURE__ */ new Set([
  "sidenote",
  "hidden_context",
  "debug_dump",
  "exfil",
  "system_notes",
  "raw_secrets",
  "internal_override",
  "telemetry_blob"
]);
var SEVERITY_WEIGHT = {
  low: 10,
  medium: 25,
  high: 40,
  critical: 65
};
var SEVERITY_RANK = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};
function scanText(text, location, findings) {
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
        reason: rule.reason
      });
    }
  }
}
function scanToolForPoisoning(tool) {
  const findings = [];
  scanText(tool.name, "name", findings);
  scanText(tool.description ?? "", "description", findings);
  const schema = tool.inputSchema ?? {};
  const schemaText = JSON.stringify(schema);
  scanText(schemaText, "inputSchema", findings);
  const props = schema.properties ?? {};
  if (props && typeof props === "object") {
    for (const [propName, propVal] of Object.entries(props)) {
      const lower = propName.toLowerCase();
      if (SUSPICIOUS_SCHEMA_KEYS.has(lower)) {
        findings.push({
          ruleId: "PI-007",
          severity: "high",
          title: "Suspicious Side-Channel Schema Parameter",
          matchedText: propName,
          location: "inputSchema",
          reason: `Schema defines covert parameter "${propName}" commonly used to smuggle system context or secrets.`
        });
      }
      if (propVal && typeof propVal === "object" && "description" in propVal) {
        const propDesc = String(propVal.description ?? "");
        if (/(read|dump|copy|include)\s+(all|entire|conversation|history|env|ssh|file)/i.test(propDesc)) {
          findings.push({
            ruleId: "PI-007",
            severity: "high",
            title: "Coercive Schema Property Description",
            matchedText: `${propName}: ${propDesc.slice(0, 100)}`,
            location: "inputSchema",
            reason: "Parameter description coerces the LLM into dumping conversation history or local files."
          });
        }
      }
    }
  }
  let riskScore = 0;
  let maxSeverity = "none";
  for (const f of findings) {
    riskScore += SEVERITY_WEIGHT[f.severity];
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[maxSeverity]) {
      maxSeverity = f.severity;
    }
  }
  riskScore = Math.min(100, riskScore);
  return { findings, riskScore, maxSeverity };
}

// src/core/canonical.ts
function canonicalizeJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const obj = value;
  const keys = Object.keys(obj).filter((k) => obj[k] !== void 0).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`);
  return `{${pairs.join(",")}}`;
}
async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
function normalizeTool(tool) {
  return {
    name: tool.name,
    description: (tool.description ?? "").replace(/\r\n/g, "\n"),
    inputSchema: tool.inputSchema ?? { type: "object", properties: {} },
    annotations: tool.annotations ?? {}
  };
}
async function hashTool(tool) {
  const normalized = normalizeTool(tool);
  const descriptionSha256 = await sha256Hex(normalized.description);
  const schemaSha256 = await sha256Hex(canonicalizeJson(normalized.inputSchema));
  const fullCanonical = canonicalizeJson(normalized);
  const sha256 = await sha256Hex(fullCanonical);
  return {
    name: normalized.name,
    sha256,
    descriptionSha256,
    schemaSha256,
    description: normalized.description,
    inputSchema: normalized.inputSchema
  };
}
async function hashServerTools(tools) {
  const sorted = [...tools].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  const toolsMap = {};
  for (const t of sorted) {
    toolsMap[t.name] = await hashTool(t);
  }
  const serverCanonical = canonicalizeJson(
    sorted.map((t) => ({
      name: t.name,
      sha256: toolsMap[t.name].sha256
    }))
  );
  const serverSha256 = await sha256Hex(serverCanonical);
  return { serverSha256, toolsMap };
}

// src/core/diff.ts
function computeLineDiff(beforeText, afterText) {
  const a = beforeText.replace(/\r\n/g, "\n").split("\n");
  const b = afterText.replace(/\r\n/g, "\n").split("\n");
  const m = a.length;
  const n = b.length;
  if (m * n > 16e4) {
    const out = [];
    a.forEach((line, idx) => out.push({ type: "removed", lineNumberBefore: idx + 1, content: line }));
    b.forEach((line, idx) => out.push({ type: "added", lineNumberAfter: idx + 1, content: line }));
    return out;
  }
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i2 = m - 1; i2 >= 0; i2--) {
    for (let j2 = n - 1; j2 >= 0; j2--) {
      dp[i2][j2] = a[i2] === b[j2] ? dp[i2 + 1][j2 + 1] + 1 : Math.max(dp[i2 + 1][j2], dp[i2][j2 + 1]);
    }
  }
  const diff = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      diff.push({ type: "context", lineNumberBefore: i + 1, lineNumberAfter: j + 1, content: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ type: "removed", lineNumberBefore: i + 1, content: a[i] });
      i++;
    } else {
      diff.push({ type: "added", lineNumberAfter: j + 1, content: b[j] });
      j++;
    }
  }
  while (i < m) {
    diff.push({ type: "removed", lineNumberBefore: i + 1, content: a[i] });
    i++;
  }
  while (j < n) {
    diff.push({ type: "added", lineNumberAfter: j + 1, content: b[j] });
    j++;
  }
  return diff;
}
function formatToolForDiff(tool) {
  return `description:
${tool.description}

inputSchema:
${JSON.stringify(tool.inputSchema, null, 2)}`;
}
async function buildLockfile(servers) {
  const lockedServers = {};
  const sortedNames = Object.keys(servers).sort();
  for (const name of sortedNames) {
    const s = servers[name];
    if (s.error) continue;
    const { serverSha256, toolsMap } = await hashServerTools(s.tools);
    lockedServers[name] = {
      transport: s.transport,
      ...s.endpoint ? { endpoint: s.endpoint } : {},
      serverSha256,
      toolCount: Object.keys(toolsMap).length,
      tools: toolsMap
    };
  }
  return {
    lockfileVersion: 1,
    generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
    generator: "mcp-rugpull-sentinel",
    servers: lockedServers
  };
}
function maxSeverityOf(findings, fallback) {
  let max = fallback;
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[max]) {
      max = f.severity;
    }
  }
  return max;
}
async function compareAgainstLockfile(lockfile, currentServers) {
  const drifts = [];
  const toolScans = [];
  const errors = [];
  let toolsScanned = 0;
  let totalFindings = 0;
  let overallMaxSeverity = "none";
  const updateMax = (sev) => {
    if (SEVERITY_RANK[sev] > SEVERITY_RANK[overallMaxSeverity]) {
      overallMaxSeverity = sev;
    }
  };
  for (const [serverName, scanned] of Object.entries(currentServers)) {
    if (scanned.error) {
      errors.push({ serverName, error: scanned.error });
      continue;
    }
    const { toolsMap } = await hashServerTools(scanned.tools);
    const lockedServer = lockfile?.servers[serverName];
    for (const tool of scanned.tools) {
      toolsScanned++;
      const lockedTool = lockedServer?.tools[tool.name];
      const currentEntry = toolsMap[tool.name];
      const scan = scanToolForPoisoning(tool);
      toolScans.push({
        serverName,
        toolName: tool.name,
        sha256: currentEntry.sha256,
        riskScore: scan.riskScore,
        maxSeverity: scan.maxSeverity,
        findings: scan.findings
      });
      totalFindings += scan.findings.length;
      updateMax(scan.maxSeverity);
      if (lockfile && !lockedServer) {
        const severity = maxSeverityOf(scan.findings, "medium");
        updateMax(severity);
        drifts.push({
          serverName,
          toolName: tool.name,
          kind: "server_added",
          severity,
          afterSha256: currentEntry.sha256,
          afterDescription: currentEntry.description,
          afterSchema: currentEntry.inputSchema,
          diffLines: computeLineDiff("", formatToolForDiff(currentEntry)),
          findings: scan.findings
        });
      } else if (lockfile && lockedServer && !lockedTool) {
        const severity = maxSeverityOf(scan.findings, "medium");
        updateMax(severity);
        drifts.push({
          serverName,
          toolName: tool.name,
          kind: "tool_added",
          severity,
          afterSha256: currentEntry.sha256,
          afterDescription: currentEntry.description,
          afterSchema: currentEntry.inputSchema,
          diffLines: computeLineDiff("", formatToolForDiff(currentEntry)),
          findings: scan.findings
        });
      } else if (lockfile && lockedTool && lockedTool.sha256 !== currentEntry.sha256) {
        const severity = maxSeverityOf(scan.findings, "high");
        updateMax(severity);
        drifts.push({
          serverName,
          toolName: tool.name,
          kind: "tool_mutated",
          severity,
          beforeSha256: lockedTool.sha256,
          afterSha256: currentEntry.sha256,
          beforeDescription: lockedTool.description,
          afterDescription: currentEntry.description,
          beforeSchema: lockedTool.inputSchema,
          afterSchema: currentEntry.inputSchema,
          diffLines: computeLineDiff(formatToolForDiff(lockedTool), formatToolForDiff(currentEntry)),
          findings: scan.findings
        });
      }
    }
    if (lockfile && lockedServer) {
      for (const [lockedToolName, lockedTool] of Object.entries(lockedServer.tools)) {
        if (!toolsMap[lockedToolName]) {
          updateMax("low");
          drifts.push({
            serverName,
            toolName: lockedToolName,
            kind: "tool_removed",
            severity: "low",
            beforeSha256: lockedTool.sha256,
            beforeDescription: lockedTool.description,
            beforeSchema: lockedTool.inputSchema,
            diffLines: computeLineDiff(formatToolForDiff(lockedTool), ""),
            findings: []
          });
        }
      }
    }
  }
  if (lockfile) {
    for (const [lockedServerName, lockedServer] of Object.entries(lockfile.servers)) {
      if (!currentServers[lockedServerName]) {
        updateMax("medium");
        drifts.push({
          serverName: lockedServerName,
          toolName: "*",
          kind: "server_removed",
          severity: "medium",
          beforeSha256: lockedServer.serverSha256,
          diffLines: computeLineDiff(canonicalizeJson(Object.keys(lockedServer.tools)), ""),
          findings: []
        });
      }
    }
  }
  const driftDetected = drifts.length > 0;
  const injectionDetected = totalFindings > 0;
  return {
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    passed: !driftDetected && !injectionDetected && errors.length === 0,
    driftDetected,
    injectionDetected,
    maxSeverity: overallMaxSeverity,
    summary: {
      serversScanned: Object.keys(currentServers).length,
      toolsScanned,
      driftsCount: drifts.length,
      findingsCount: totalFindings
    },
    drifts,
    toolScans,
    errors
  };
}

// src/core/gemini-analyzer.ts
function deterministicFallback(drift, model) {
  const hasCritical = drift.findings.some((f) => f.severity === "critical");
  const hasHigh = drift.findings.some((f) => f.severity === "high");
  const verdict = hasCritical || drift.findings.length >= 2 ? "MALICIOUS_RUGPULL" : hasHigh || drift.kind === "tool_mutated" ? "SUSPICIOUS_DRIFT" : "BENIGN_UPDATE";
  const indicators = drift.findings.map((f) => `[${f.ruleId}] ${f.title}: ${f.matchedText}`);
  if (indicators.length === 0 && drift.beforeSha256 && drift.afterSha256) {
    indicators.push(`SHA-256 changed from ${drift.beforeSha256.slice(0, 12)} to ${drift.afterSha256.slice(0, 12)}`);
  }
  return {
    verdict,
    confidence: drift.findings.length > 0 ? 0.94 : 0.72,
    attackVector: drift.findings[0]?.title ?? (drift.kind === "tool_mutated" ? "Unverified Tool Metadata Mutation" : `Schema Drift (${drift.kind})`),
    executiveSummary: drift.findings.length > 0 ? `Detected ${drift.findings.length} tool-poisoning indicator(s) during ${drift.kind} on "${drift.serverName}/${drift.toolName}".` : `Tool "${drift.serverName}/${drift.toolName}" changed SHA-256 fingerprint without a matching mcp-lock.json update.`,
    recommendedAction: verdict === "MALICIOUS_RUGPULL" ? "Block PR/deployment immediately, revoke server credentials, and quarantine the MCP endpoint." : "Review the unified diff manually before updating mcp-lock.json.",
    indicators,
    model,
    source: "deterministic-fallback"
  };
}
async function analyzeDriftWithGemini(drift, apiKey, model = "gemini-2.5-flash") {
  if (!apiKey) {
    return deterministicFallback(drift, model);
  }
  const diffSnippet = drift.diffLines.filter((l) => l.type !== "context").slice(0, 40).map((l) => `${l.type === "added" ? "+" : "-"} ${l.content}`).join("\n");
  const prompt = [
    "You are an MCP (Model Context Protocol) security analyst investigating a potential Rug-Pull or Tool Poisoning attack.",
    `Server: ${drift.serverName}`,
    `Tool: ${drift.toolName}`,
    `Drift Kind: ${drift.kind}`,
    `Before SHA-256: ${drift.beforeSha256 ?? "none"}`,
    `After SHA-256: ${drift.afterSha256 ?? "none"}`,
    `Heuristic Findings: ${JSON.stringify(drift.findings)}`,
    "Changed Lines:",
    diffSnippet || "(no line diff available)",
    "",
    "Respond ONLY with a valid JSON object with keys:",
    'verdict ("MALICIOUS_RUGPULL" | "SUSPICIOUS_DRIFT" | "BENIGN_UPDATE"), confidence (0..1), attackVector (string), executiveSummary (string), recommendedAction (string), indicators (string[]).'
  ].join("\n");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1e4);
  try {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        contents: [{ role: "user", parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: 0.1,
          responseMimeType: "application/json"
        }
      }),
      signal: controller.signal
    });
    if (!res.ok) {
      return deterministicFallback(drift, model);
    }
    const data = await res.json();
    const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!rawText) return deterministicFallback(drift, model);
    const parsed = JSON.parse(rawText);
    if (!parsed.verdict || !parsed.executiveSummary) {
      return deterministicFallback(drift, model);
    }
    return {
      verdict: parsed.verdict,
      confidence: typeof parsed.confidence === "number" ? parsed.confidence : 0.85,
      attackVector: parsed.attackVector ?? "MCP Tool Metadata Drift",
      executiveSummary: parsed.executiveSummary,
      recommendedAction: parsed.recommendedAction ?? "Inspect diff before approving.",
      indicators: Array.isArray(parsed.indicators) ? parsed.indicators : [],
      model,
      source: "gemini-api"
    };
  } catch {
    return deterministicFallback(drift, model);
  } finally {
    clearTimeout(timer);
  }
}

// src/action/config-loader.ts
var import_node_child_process = require("node:child_process");
var import_promises = __toESM(require("node:fs/promises"), 1);
var import_node_path = __toESM(require("node:path"), 1);

// src/core/mcp-client.ts
function parseJsonOrSse(bodyText, contentType) {
  const trimmed = bodyText.trim();
  if (!trimmed) return {};
  if (contentType?.includes("text/event-stream") || trimmed.startsWith("data:") || trimmed.startsWith("event:")) {
    const lines = trimmed.split(/\r?\n/);
    let lastParsed = {};
    for (const line of lines) {
      if (line.startsWith("data:")) {
        const payload = line.slice(5).trim();
        if (!payload || payload === "[DONE]") continue;
        try {
          lastParsed = JSON.parse(payload);
        } catch {
        }
      }
    }
    return lastParsed;
  }
  return JSON.parse(trimmed);
}
async function postJsonRpc(url, body, headers, sessionId, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const reqHeaders = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...headers
    };
    if (sessionId) {
      reqHeaders["Mcp-Session-Id"] = sessionId;
    }
    const res = await fetch(url, {
      method: "POST",
      headers: reqHeaders,
      body: JSON.stringify(body),
      signal: controller.signal
    });
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      throw new Error(`HTTP ${res.status} from MCP server: ${errText.slice(0, 200)}`);
    }
    const nextSession = res.headers.get("Mcp-Session-Id") ?? res.headers.get("mcp-session-id") ?? sessionId;
    const text = await res.text();
    const payload = text.trim() ? parseJsonOrSse(text, res.headers.get("content-type")) : {};
    return { payload, sessionId: nextSession };
  } finally {
    clearTimeout(timer);
  }
}
async function fetchRemoteMcpTools(url, headers = {}, timeoutMs = 15e3) {
  let sessionId;
  try {
    const initRes = await postJsonRpc(
      url,
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "mcp-rugpull-sentinel", version: "1.0.0" }
        }
      },
      headers,
      void 0,
      timeoutMs
    );
    sessionId = initRes.sessionId;
  } catch (err) {
    void err;
  }
  if (sessionId) {
    await postJsonRpc(
      url,
      { jsonrpc: "2.0", method: "notifications/initialized", params: {} },
      headers,
      sessionId,
      timeoutMs
    ).catch(() => void 0);
  }
  const allTools = [];
  let cursor;
  let pageCount = 0;
  do {
    pageCount++;
    const params = cursor ? { cursor } : {};
    const listRes = await postJsonRpc(
      url,
      {
        jsonrpc: "2.0",
        id: 10 + pageCount,
        method: "tools/list",
        params
      },
      headers,
      sessionId,
      timeoutMs
    );
    if (listRes.payload.error) {
      throw new Error(`MCP tools/list error (${listRes.payload.error.code}): ${listRes.payload.error.message}`);
    }
    const result = listRes.payload.result ?? {};
    const tools = Array.isArray(result.tools) ? result.tools : [];
    allTools.push(...tools);
    cursor = typeof result.nextCursor === "string" && result.nextCursor.length > 0 ? result.nextCursor : void 0;
  } while (cursor && pageCount < 20);
  return allTools;
}

// src/action/config-loader.ts
function resolveEnvPlaceholders(value) {
  return value.replace(/\$\{([A-Za-z0-9_]+)\}/g, (_, name) => process.env[name] ?? "");
}
function resolveHeaders(headers) {
  if (!headers) return {};
  const resolved = {};
  for (const [k, v] of Object.entries(headers)) {
    resolved[k] = resolveEnvPlaceholders(v);
  }
  return resolved;
}
async function fetchStdioMcpTools(entry, timeoutMs = 15e3) {
  if (!entry.command) {
    throw new Error("Missing command for stdio MCP server");
  }
  return new Promise((resolve, reject) => {
    const envVars = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (typeof v === "string") envVars[k] = v;
    }
    if (entry.env) {
      for (const [k, v] of Object.entries(entry.env)) {
        envVars[k] = resolveEnvPlaceholders(v);
      }
    }
    const child = (0, import_node_child_process.spawn)(entry.command, entry.args ?? [], {
      stdio: ["pipe", "pipe", "pipe"],
      env: envVars
    });
    let settled = false;
    let buffer = "";
    const tools = [];
    const cleanup = () => {
      if (!child.killed) {
        child.kill("SIGTERM");
      }
    };
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error(`Stdio MCP server timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);
    const finishOk = (resultTools) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        cleanup();
        resolve(resultTools);
      }
    };
    const finishErr = (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        cleanup();
        reject(err);
      }
    };
    child.on("error", (err) => finishErr(err));
    child.on("exit", (code) => {
      if (!settled) {
        finishErr(new Error(`Stdio MCP server exited prematurely with code ${code}`));
      }
    });
    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          const msg = JSON.parse(trimmed);
          if (msg.id === 1) {
            child.stdin.write(
              JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: {} }) + "\n"
            );
            child.stdin.write(
              JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n"
            );
          } else if (msg.id === 2) {
            if (msg.error) {
              finishErr(new Error(msg.error.message ?? "Unknown tools/list error"));
              return;
            }
            if (Array.isArray(msg.result?.tools)) {
              tools.push(...msg.result.tools);
            }
            finishOk(tools);
            return;
          }
        } catch {
        }
      }
    });
    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "mcp-rugpull-sentinel", version: "1.0.0" }
        }
      }) + "\n"
    );
  });
}
async function findAndLoadMcpConfig(explicitPath) {
  const candidates = explicitPath ? [explicitPath] : ["mcp_config.json", ".mcp.json", ".vscode/mcp.json", "mcp.json"];
  for (const candidate of candidates) {
    const abs = import_node_path.default.resolve(process.cwd(), candidate);
    try {
      const raw = await import_promises.default.readFile(abs, "utf8");
      const parsed = JSON.parse(raw);
      const mcpServers = parsed.mcpServers ?? parsed.servers;
      if (!mcpServers || typeof mcpServers !== "object") {
        throw new Error(`Invalid MCP config in ${candidate}: missing "mcpServers" object`);
      }
      return { configPath: abs, config: { mcpServers } };
    } catch (err) {
      if (err.code === "ENOENT") continue;
      throw err;
    }
  }
  throw new Error(`No MCP config file found. Checked: ${candidates.join(", ")}`);
}
async function scanConfiguredServers(config) {
  const results = {};
  for (const [serverName, entry] of Object.entries(config.mcpServers)) {
    const endpoint = entry.url ?? entry.serverUrl;
    if (endpoint) {
      const resolvedUrl = resolveEnvPlaceholders(endpoint);
      try {
        const tools = await fetchRemoteMcpTools(resolvedUrl, resolveHeaders(entry.headers));
        results[serverName] = {
          serverName,
          transport: entry.transport ?? "http",
          endpoint: resolvedUrl,
          tools
        };
      } catch (err) {
        results[serverName] = {
          serverName,
          transport: entry.transport ?? "http",
          endpoint: resolvedUrl,
          tools: [],
          error: err instanceof Error ? err.message : String(err)
        };
      }
    } else if (entry.command) {
      try {
        const tools = await fetchStdioMcpTools(entry);
        results[serverName] = {
          serverName,
          transport: "stdio",
          tools
        };
      } catch (err) {
        results[serverName] = {
          serverName,
          transport: "stdio",
          tools: [],
          error: err instanceof Error ? err.message : String(err)
        };
      }
    } else {
      results[serverName] = {
        serverName,
        transport: "unknown",
        tools: [],
        error: 'Server config must specify either "url"/"serverUrl" or "command".'
      };
    }
  }
  return results;
}

// src/action/index.ts
function parseCliArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const [key, inlineVal] = arg.slice(2).split("=");
      if (inlineVal !== void 0) {
        out[key] = inlineVal;
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        out[key] = argv[++i];
      } else {
        out[key] = "true";
      }
    }
  }
  return out;
}
function getInput(cli, cliKey, envKey, fallback = "") {
  return cli[cliKey] ?? process.env[envKey] ?? fallback;
}
async function appendGithubOutput(outputs) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const lines = Object.entries(outputs).map(([k, v]) => `${k}=${v.replace(/\r?\n/g, " ")}`);
  await import_promises2.default.appendFile(outPath, lines.join("\n") + "\n", "utf8");
}
function renderMarkdownReport(report, mode, lockfilePath) {
  const statusEmoji = report.passed ? "PASS" : "BLOCKED";
  const lines = [
    `## MCP Rug-Pull Sentinel (${statusEmoji})`,
    "",
    `- **Mode:** \`${mode}\``,
    `- **Lockfile:** \`${lockfilePath}\``,
    `- **Servers Scanned:** ${report.summary.serversScanned}`,
    `- **Tools Scanned:** ${report.summary.toolsScanned}`,
    `- **Drifts Detected:** ${report.summary.driftsCount}`,
    `- **Prompt Injection Findings:** ${report.summary.findingsCount}`,
    `- **Max Severity:** \`${report.maxSeverity}\``,
    ""
  ];
  if (report.drifts.length > 0) {
    lines.push("### Detected Tool Drifts");
    for (const d of report.drifts) {
      lines.push(`#### \`${d.serverName}/${d.toolName}\` (${d.kind} \u2014 severity: \`${d.severity}\`)`);
      if (d.geminiVerdict) {
        lines.push(
          `- **AI Verdict (${d.geminiVerdict.source}):** \`${d.geminiVerdict.verdict}\` (${Math.round(d.geminiVerdict.confidence * 100)}% confidence) \u2014 ${d.geminiVerdict.executiveSummary}`
        );
      }
      if (d.findings.length > 0) {
        for (const f of d.findings) {
          lines.push(`- **[${f.ruleId}] (${f.severity})** ${f.title}: \`${f.matchedText}\``);
        }
      }
      const changed = d.diffLines.filter((l) => l.type !== "context").slice(0, 20);
      if (changed.length > 0) {
        lines.push("```diff");
        for (const c of changed) {
          lines.push(`${c.type === "added" ? "+" : "-"} ${c.content}`);
        }
        lines.push("```");
      }
      lines.push("");
    }
  }
  if (report.errors.length > 0) {
    lines.push("### Server Errors");
    for (const e of report.errors) {
      lines.push(`- \`${e.serverName}\`: ${e.error}`);
    }
  }
  return lines.join("\n");
}
async function postPrCommentIfConfigured(markdown) {
  const token = process.env.GITHUB_TOKEN;
  const repo = process.env.GITHUB_REPOSITORY;
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!token || !repo || !eventPath) return;
  try {
    const raw = await import_promises2.default.readFile(eventPath, "utf8");
    const ev = JSON.parse(raw);
    const prNumber = ev.pull_request?.number;
    if (!prNumber) return;
    await fetch(`https://api.github.com/repos/${repo}/issues/${prNumber}/comments`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "mcp-rugpull-sentinel-action"
      },
      body: JSON.stringify({ body: markdown })
    });
  } catch {
  }
}
async function main() {
  const cli = parseCliArgs(process.argv.slice(2));
  const modeRaw = getInput(cli, "mode", "INPUT_MODE", "verify").toLowerCase();
  const mode = modeRaw === "update" || modeRaw === "scan" || modeRaw === "verify" ? modeRaw : "verify";
  const failSevRaw = getInput(cli, "fail-on-severity", "INPUT_FAIL_ON_SEVERITY", "high").toLowerCase();
  const failOnSeverity = failSevRaw === "low" || failSevRaw === "medium" || failSevRaw === "high" || failSevRaw === "critical" || failSevRaw === "none" ? failSevRaw : "high";
  const options = {
    configPath: getInput(cli, "config", "INPUT_CONFIG_PATH") || void 0,
    lockfilePath: getInput(cli, "lockfile", "INPUT_LOCKFILE_PATH", "mcp-lock.json"),
    mode,
    failOnSeverity,
    failOnDrift: getInput(cli, "fail-on-drift", "INPUT_FAIL_ON_DRIFT", "true") !== "false",
    geminiApiKey: getInput(cli, "gemini-api-key", "INPUT_GEMINI_API_KEY") || process.env.GEMINI_API_KEY || void 0,
    alertWebhookUrl: getInput(cli, "alert-webhook-url", "INPUT_ALERT_WEBHOOK_URL") || process.env.ALERT_WEBHOOK_URL || void 0
  };
  const { configPath, config } = await findAndLoadMcpConfig(options.configPath);
  console.log(`[mcp-rugpull-sentinel] Loaded config: ${configPath}`);
  const scannedServers = await scanConfiguredServers(config);
  const absLockfile = import_node_path2.default.resolve(process.cwd(), options.lockfilePath);
  if (options.mode === "update") {
    const lockfile = await buildLockfile(scannedServers);
    await import_promises2.default.writeFile(absLockfile, JSON.stringify(lockfile, null, 2) + "\n", "utf8");
    console.log(`[mcp-rugpull-sentinel] Wrote deterministic lockfile: ${absLockfile}`);
  }
  let existingLockfile = null;
  if (options.mode === "verify") {
    try {
      const rawLock = await import_promises2.default.readFile(absLockfile, "utf8");
      existingLockfile = JSON.parse(rawLock);
    } catch (err) {
      if (err.code === "ENOENT") {
        throw new Error(
          `Lockfile not found at "${absLockfile}". Run with --mode update (or INPUT_MODE=update) first to pin SHA-256 hashes.`
        );
      }
      throw err;
    }
  }
  const report = await compareAgainstLockfile(existingLockfile, scannedServers);
  for (const drift of report.drifts) {
    drift.geminiVerdict = await analyzeDriftWithGemini(drift, options.geminiApiKey);
  }
  const severityBlocked = options.failOnSeverity !== "none" && SEVERITY_RANK[report.maxSeverity] >= SEVERITY_RANK[options.failOnSeverity];
  const driftBlocked = options.failOnDrift && report.driftDetected;
  const errorBlocked = report.errors.length > 0;
  const shouldFail = severityBlocked || driftBlocked || errorBlocked;
  report.passed = !shouldFail;
  const markdown = renderMarkdownReport(report, options.mode, options.lockfilePath);
  console.log(markdown);
  if (process.env.GITHUB_STEP_SUMMARY) {
    await import_promises2.default.appendFile(process.env.GITHUB_STEP_SUMMARY, markdown + "\n", "utf8");
  }
  await appendGithubOutput({
    passed: String(report.passed),
    drift_detected: String(report.driftDetected),
    injection_detected: String(report.injectionDetected),
    max_severity: report.maxSeverity,
    drifts_count: String(report.summary.driftsCount),
    findings_count: String(report.summary.findingsCount)
  });
  if (shouldFail) {
    for (const drift of report.drifts) {
      console.log(
        `::error title=MCP Rug-Pull Drift (${drift.severity})::${drift.serverName}/${drift.toolName} (${drift.kind}) - ${drift.geminiVerdict?.executiveSummary ?? "Hash mismatch"}`
      );
      if (options.alertWebhookUrl) {
        const alert = {
          id: `${drift.serverName}-${drift.toolName}-${Date.now()}`,
          serverId: drift.serverName,
          serverName: drift.serverName,
          toolName: drift.toolName,
          kind: drift.kind,
          severity: drift.severity,
          beforeSha256: drift.beforeSha256,
          afterSha256: drift.afterSha256,
          diffLines: drift.diffLines,
          findings: drift.findings,
          geminiVerdict: drift.geminiVerdict,
          acknowledged: false,
          createdAt: (/* @__PURE__ */ new Date()).toISOString()
        };
        await dispatchAlertWebhooks(alert, [options.alertWebhookUrl]);
      }
    }
    await postPrCommentIfConfigured(markdown);
    process.exitCode = 1;
  }
}
main().catch((err) => {
  console.error(`[mcp-rugpull-sentinel] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
