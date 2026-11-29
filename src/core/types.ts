export type SeverityLevel = 'low' | 'medium' | 'high' | 'critical';

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface McpServerConfigEntry {
  url?: string;
  serverUrl?: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  headers?: Record<string, string>;
  transport?: 'http' | 'sse' | 'stdio';
}

export interface McpConfigFile {
  mcpServers: Record<string, McpServerConfigEntry>;
}

export interface LockedToolEntry {
  name: string;
  sha256: string;
  descriptionSha256: string;
  schemaSha256: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface LockedServerEntry {
  transport: string;
  endpoint?: string;
  serverSha256: string;
  toolCount: number;
  tools: Record<string, LockedToolEntry>;
}

export interface McpLockfile {
  lockfileVersion: 1;
  generatedAt: string;
  generator: 'mcp-rugpull-sentinel';
  servers: Record<string, LockedServerEntry>;
}

export interface PromptInjectionFinding {
  ruleId: string;
  severity: SeverityLevel;
  title: string;
  matchedText: string;
  location: 'description' | 'inputSchema' | 'name';
  reason: string;
}

export interface DiffLine {
  type: 'context' | 'added' | 'removed';
  lineNumberBefore?: number;
  lineNumberAfter?: number;
  content: string;
}

export type DriftKind = 'tool_mutated' | 'tool_added' | 'tool_removed' | 'server_added' | 'server_removed';

export interface GeminiSecurityVerdict {
  verdict: 'MALICIOUS_RUGPULL' | 'SUSPICIOUS_DRIFT' | 'BENIGN_UPDATE';
  confidence: number;
  attackVector: string;
  executiveSummary: string;
  recommendedAction: string;
  indicators: string[];
  model: string;
  source: 'gemini-api' | 'deterministic-fallback';
}

export interface ToolDriftEvent {
  serverName: string;
  toolName: string;
  kind: DriftKind;
  severity: SeverityLevel;
  beforeSha256?: string;
  afterSha256?: string;
  beforeDescription?: string;
  afterDescription?: string;
  beforeSchema?: Record<string, unknown>;
  afterSchema?: Record<string, unknown>;
  diffLines: DiffLine[];
  findings: PromptInjectionFinding[];
  geminiVerdict?: GeminiSecurityVerdict;
}

export interface ScannedServerData {
  serverName: string;
  transport: string;
  endpoint?: string;
  tools: McpToolDefinition[];
  error?: string;
}

export interface ToolScanResult {
  serverName: string;
  toolName: string;
  sha256: string;
  riskScore: number;
  maxSeverity: SeverityLevel | 'none';
  findings: PromptInjectionFinding[];
}

export interface AuditReport {
  timestamp: string;
  passed: boolean;
  driftDetected: boolean;
  injectionDetected: boolean;
  maxSeverity: SeverityLevel | 'none';
  summary: {
    serversScanned: number;
    toolsScanned: number;
    driftsCount: number;
    findingsCount: number;
  };
  drifts: ToolDriftEvent[];
  toolScans: ToolScanResult[];
  errors: Array<{ serverName: string; error: string }>;
}

export type ServerHealthStatus = 'clean' | 'drift_detected' | 'poisoned' | 'error' | 'pending';

export interface MonitoredServer {
  id: string;
  name: string;
  url: string;
  headersJson?: string;
  ownerEmail: string;
  planTier: 'free' | 'pro_29' | 'team_59';
  webhookUrl?: string;
  enabled: boolean;
  lastCheckedAt?: string;
  lastStatus: ServerHealthStatus;
  lastServerSha256?: string;
  createdAt: string;
}

export interface DriftAlertRecord {
  id: string;
  serverId: string;
  serverName: string;
  toolName: string;
  kind: DriftKind;
  severity: SeverityLevel;
  beforeSha256?: string;
  afterSha256?: string;
  diffLines: DiffLine[];
  findings: PromptInjectionFinding[];
  geminiVerdict?: GeminiSecurityVerdict;
  acknowledged: boolean;
  createdAt: string;
}

export interface SubscriptionRecord {
  customerId: string;
  email: string;
  planTier: 'free' | 'pro_29' | 'team_59';
  status: string;
  paddleSubscriptionId: string;
  updatedAt: string;
}
