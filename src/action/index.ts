import fs from 'node:fs/promises';
import path from 'node:path';
import { dispatchAlertWebhooks } from '../core/alerts.js';
import { SEVERITY_RANK } from '../core/detector.js';
import { buildLockfile, compareAgainstLockfile } from '../core/diff.js';
import { analyzeDriftWithGemini } from '../core/gemini-analyzer.js';
import type { AuditReport, DriftAlertRecord, McpLockfile, SeverityLevel } from '../core/types.js';
import { findAndLoadMcpConfig, scanConfiguredServers } from './config-loader.js';

interface ActionOptions {
  configPath?: string;
  lockfilePath: string;
  mode: 'verify' | 'update' | 'scan';
  failOnSeverity: SeverityLevel | 'none';
  failOnDrift: boolean;
  geminiApiKey?: string;
  alertWebhookUrl?: string;
}

function parseCliArgs(argv: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const [key, inlineVal] = arg.slice(2).split('=');
      if (inlineVal !== undefined) {
        out[key] = inlineVal;
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        out[key] = argv[++i];
      } else {
        out[key] = 'true';
      }
    }
  }
  return out;
}

function getInput(cli: Record<string, string>, cliKey: string, envKey: string, fallback = ''): string {
  return cli[cliKey] ?? process.env[envKey] ?? fallback;
}

async function appendGithubOutput(outputs: Record<string, string>): Promise<void> {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const lines = Object.entries(outputs).map(([k, v]) => `${k}=${v.replace(/\r?\n/g, ' ')}`);
  await fs.appendFile(outPath, lines.join('\n') + '\n', 'utf8');
}

function renderMarkdownReport(report: AuditReport, mode: string, lockfilePath: string): string {
  const statusEmoji = report.passed ? 'PASS' : 'BLOCKED';
  const lines: string[] = [
    `## MCP Rug-Pull Sentinel (${statusEmoji})`,
    '',
    `- **Mode:** \`${mode}\``,
    `- **Lockfile:** \`${lockfilePath}\``,
    `- **Servers Scanned:** ${report.summary.serversScanned}`,
    `- **Tools Scanned:** ${report.summary.toolsScanned}`,
    `- **Drifts Detected:** ${report.summary.driftsCount}`,
    `- **Prompt Injection Findings:** ${report.summary.findingsCount}`,
    `- **Max Severity:** \`${report.maxSeverity}\``,
    '',
  ];

  if (report.drifts.length > 0) {
    lines.push('### Detected Tool Drifts');
    for (const d of report.drifts) {
      lines.push(`#### \`${d.serverName}/${d.toolName}\` (${d.kind} — severity: \`${d.severity}\`)`);
      if (d.geminiVerdict) {
        lines.push(
          `- **AI Verdict (${d.geminiVerdict.source}):** \`${d.geminiVerdict.verdict}\` (${Math.round(d.geminiVerdict.confidence * 100)}% confidence) — ${d.geminiVerdict.executiveSummary}`
        );
      }
      if (d.findings.length > 0) {
        for (const f of d.findings) {
          lines.push(`- **[${f.ruleId}] (${f.severity})** ${f.title}: \`${f.matchedText}\``);
        }
      }
      const changed = d.diffLines.filter((l) => l.type !== 'context').slice(0, 20);
      if (changed.length > 0) {
        lines.push('```diff');
        for (const c of changed) {
          lines.push(`${c.type === 'added' ? '+' : '-'} ${c.content}`);
        }
        lines.push('```');
      }
      lines.push('');
    }
  }

  if (report.errors.length > 0) {
    lines.push('### Server Errors');
    for (const e of report.errors) {
      lines.push(`- \`${e.serverName}\`: ${e.error}`);
    }
  }

  return lines.join('\n');
}

async function postPrCommentIfConfigured(markdown: string): Promise<void> {
  const token = process.env.GITHUB_TOKEN;
  const repo = process.env.GITHUB_REPOSITORY;
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!token || !repo || !eventPath) return;

  try {
    const raw = await fs.readFile(eventPath, 'utf8');
    const ev = JSON.parse(raw) as { pull_request?: { number?: number } };
    const prNumber = ev.pull_request?.number;
    if (!prNumber) return;

    await fetch(`https://api.github.com/repos/${repo}/issues/${prNumber}/comments`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'User-Agent': 'mcp-rugpull-sentinel-action',
      },
      body: JSON.stringify({ body: markdown }),
    });
  } catch {
    // non-fatal if PR comment fails
  }
}

async function main(): Promise<void> {
  const cli = parseCliArgs(process.argv.slice(2));
  const modeRaw = getInput(cli, 'mode', 'INPUT_MODE', 'verify').toLowerCase();
  const mode: ActionOptions['mode'] =
    modeRaw === 'update' || modeRaw === 'scan' || modeRaw === 'verify' ? modeRaw : 'verify';

  const failSevRaw = getInput(cli, 'fail-on-severity', 'INPUT_FAIL_ON_SEVERITY', 'high').toLowerCase();
  const failOnSeverity: ActionOptions['failOnSeverity'] =
    failSevRaw === 'low' || failSevRaw === 'medium' || failSevRaw === 'high' || failSevRaw === 'critical' || failSevRaw === 'none'
      ? failSevRaw
      : 'high';

  const options: ActionOptions = {
    configPath: getInput(cli, 'config', 'INPUT_CONFIG_PATH') || undefined,
    lockfilePath: getInput(cli, 'lockfile', 'INPUT_LOCKFILE_PATH', 'mcp-lock.json'),
    mode,
    failOnSeverity,
    failOnDrift: getInput(cli, 'fail-on-drift', 'INPUT_FAIL_ON_DRIFT', 'true') !== 'false',
    geminiApiKey: getInput(cli, 'gemini-api-key', 'INPUT_GEMINI_API_KEY') || process.env.GEMINI_API_KEY || undefined,
    alertWebhookUrl:
      getInput(cli, 'alert-webhook-url', 'INPUT_ALERT_WEBHOOK_URL') || process.env.ALERT_WEBHOOK_URL || undefined,
  };

  const { configPath, config } = await findAndLoadMcpConfig(options.configPath);
  console.log(`[mcp-rugpull-sentinel] Loaded config: ${configPath}`);

  const scannedServers = await scanConfiguredServers(config);
  const absLockfile = path.resolve(process.cwd(), options.lockfilePath);

  if (options.mode === 'update') {
    const lockfile = await buildLockfile(scannedServers);
    await fs.writeFile(absLockfile, JSON.stringify(lockfile, null, 2) + '\n', 'utf8');
    console.log(`[mcp-rugpull-sentinel] Wrote deterministic lockfile: ${absLockfile}`);
  }

  let existingLockfile: McpLockfile | null = null;
  if (options.mode === 'verify') {
    try {
      const rawLock = await fs.readFile(absLockfile, 'utf8');
      existingLockfile = JSON.parse(rawLock) as McpLockfile;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        throw new Error(
          `Lockfile not found at "${absLockfile}". Run with --mode update (or INPUT_MODE=update) first to pin SHA-256 hashes.`
        );
      }
      throw err;
    }
  }

  const report = await compareAgainstLockfile(existingLockfile, scannedServers);

  // Enrich drifts with Gemini AI forensics
  for (const drift of report.drifts) {
    drift.geminiVerdict = await analyzeDriftWithGemini(drift, options.geminiApiKey);
  }

  // Determine policy failure
  const severityBlocked =
    options.failOnSeverity !== 'none' &&
    SEVERITY_RANK[report.maxSeverity] >= SEVERITY_RANK[options.failOnSeverity];
  const driftBlocked = options.failOnDrift && report.driftDetected;
  const errorBlocked = report.errors.length > 0;
  const shouldFail = severityBlocked || driftBlocked || errorBlocked;

  report.passed = !shouldFail;

  const markdown = renderMarkdownReport(report, options.mode, options.lockfilePath);
  console.log(markdown);

  if (process.env.GITHUB_STEP_SUMMARY) {
    await fs.appendFile(process.env.GITHUB_STEP_SUMMARY, markdown + '\n', 'utf8');
  }

  await appendGithubOutput({
    passed: String(report.passed),
    drift_detected: String(report.driftDetected),
    injection_detected: String(report.injectionDetected),
    max_severity: report.maxSeverity,
    drifts_count: String(report.summary.driftsCount),
    findings_count: String(report.summary.findingsCount),
  });

  if (shouldFail) {
    for (const drift of report.drifts) {
      console.log(
        `::error title=MCP Rug-Pull Drift (${drift.severity})::${drift.serverName}/${drift.toolName} (${drift.kind}) - ${drift.geminiVerdict?.executiveSummary ?? 'Hash mismatch'}`
      );
      if (options.alertWebhookUrl) {
        const alert: DriftAlertRecord = {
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
          createdAt: new Date().toISOString(),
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
