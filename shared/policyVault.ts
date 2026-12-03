export type TrustTier = 'verified_partner' | 'external_peer' | 'untrusted_sandbox';
export type FieldClassification = 'public' | 'scoped' | 'restricted';
export type BoundaryDirection = 'caller_to_peer' | 'peer_to_caller';
export type ScrubDecision = 'ALLOW' | 'ALIASED' | 'SCRUB';
export type ScrubReason =
  | 'EXPLICIT_ALLOW_RULE'
  | 'ALIASED_ALLOW_RULE'
  | 'HARD_DENY_PRIVATE_GUARD'
  | 'UNLISTED_BY_DEFAULT'
  | 'CONSENT_REQUIRED_BLOCK'
  | 'BYOK_LOCAL_ONLY';

export interface SlyDataAllowRule {
  id: string;
  pattern: string;
  targetKey?: string;
  direction: BoundaryDirection | 'both';
  classification: FieldClassification;
  enabled: boolean;
}

export interface ScrubTraceEntry {
  path: string;
  outputPath: string | null;
  valueType: string;
  classification: FieldClassification;
  decision: ScrubDecision;
  reason: ScrubReason;
  ruleId: string | null;
  rulePattern: string | null;
}

export interface ScrubOptions {
  direction: BoundaryDirection;
  consentGranted: boolean;
  rules: SlyDataAllowRule[];
  extraDenyPatterns?: string[];
}

export interface ScrubResult {
  direction: BoundaryDirection;
  consentGranted: boolean;
  serializedPayload: Record<string, unknown>;
  serializedJson: string;
  allowedPaths: string[];
  scrubbedPaths: string[];
  traces: ScrubTraceEntry[];
  leakCheckPassed: boolean;
  leakedProtectedPaths: string[];
  inputBytes: number;
  outputBytes: number;
}

export type ConsentDecision = 'GRANT' | 'DENY' | 'REVOKE';

export interface ConsentLedgerEntry {
  id: string;
  seq: number;
  timestampIso: string;
  callerOrigin: string;
  peerOrigin: string;
  peerId: string;
  decision: ConsentDecision;
  scopes: string[];
  reason: string;
  expiresAtIso?: string;
  prevHash: string;
  entryHash: string;
}

export interface ConsentEvaluation {
  permitted: boolean;
  decision: ConsentDecision | 'NONE';
  activeEntry: ConsentLedgerEntry | null;
  missingScopes: string[];
  expired: boolean;
  reason: string;
}

export interface CircuitBreakerConfig {
  maxDepth: number;
  maxSteps: number;
  maxTokens: number;
  maxCrossOriginHops: number;
  timeoutMs: number;
}

export interface ExecutionTelemetry {
  currentDepth: number;
  totalSteps: number;
  totalTokens: number;
  crossOriginHops: number;
  elapsedMs: number;
  visitedPeers: string[];
}

export type BreakerTripReason =
  | 'MAX_DEPTH'
  | 'MAX_STEPS'
  | 'MAX_TOKENS'
  | 'MAX_HOPS'
  | 'CYCLE_DETECTED'
  | 'TIMEOUT';

export interface CircuitBreakerResult {
  state: 'CLOSED' | 'HALF_OPEN' | 'TRIPPED';
  canContinue: boolean;
  trippedBy: BreakerTripReason[];
  utilization: {
    depthPct: number;
    stepsPct: number;
    tokensPct: number;
    hopsPct: number;
    timeoutPct: number;
  };
  cyclePeers: string[];
  remediation: string;
}

export interface VisitorByokSession {
  sessionId: string;
  provider: 'openai' | 'anthropic' | 'gemini' | 'local_mock';
  keyAlias: string;
  syntheticHandle: string;
  retentionPolicy: 'memory_only' | 'session_ephemeral';
  transmitCrossOrigin: false;
  boundOrigin: string;
}

export interface AgentManifestSpec {
  profileVersion: string;
  name: string;
  origin: string;
  networkUrl: string;
  frontAgent: string;
  cors: {
    allowOrigin: string;
    allowMethods: string[];
    allowHeaders: string[];
  };
  slyDataBoundary: {
    defaultPolicy: 'deny' | 'allow';
    protectedFieldsBlocked: boolean;
    consentLedgerRequired: boolean;
    visitorByokLocalOnly: boolean;
  };
  peerPolicies: Array<{
    peerId: string;
    origin: string;
    trustTier: TrustTier;
    allowedScopes: string[];
  }>;
}

export interface NeuroSanAgentNode {
  name: string;
  instructions: string;
  tools?: string[];
  allow?: {
    to_downstream?: {
      sly_data?: Record<string, boolean | string>;
    };
    from_downstream?: {
      sly_data?: Record<string, boolean | string>;
    };
  };
}

export interface NeuroSanNetworkSpec {
  network_name: string;
  profile_version: string;
  front_agent: string;
  llm_config: {
    model_name: string;
    visitor_byok_supported: boolean;
  };
  circuit_breaker: CircuitBreakerConfig;
  agents: NeuroSanAgentNode[];
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  checks: Array<{
    id: string;
    label: string;
    passed: boolean;
    detail: string;
  }>;
}

export interface PolicyScenario {
  id: string;
  title: string;
  subtitle: string;
  badge: string;
  callerOrigin: string;
  peerId: string;
  peerOrigin: string;
  peerName: string;
  trustTier: TrustTier;
  direction: BoundaryDirection;
  requestedScopes: string[];
  inboundSlyData: Record<string, unknown>;
  allowRules: SlyDataAllowRule[];
  breakerConfig: CircuitBreakerConfig;
  telemetry: ExecutionTelemetry;
  byokSession: VisitorByokSession;
  initialLedger: ConsentLedgerEntry[];
  notes: string;
}

const HARD_PROTECTED_KEY_TOKENS = [
  'apikey',
  'api_key',
  'sessiontoken',
  'session_token',
  'patientdob',
  'patient_dob',
  'dateofbirth',
  'dob',
  'ssn',
  'secret',
  'password',
  'privatekey',
  'private_key',
  'privatecredential',
  'authheader',
  'bearertoken',
  'accesssecret',
  'byok',
  'visitorbyok',
  'creditcard',
  'cardnumber',
];

const BYOK_KEY_TOKENS = ['byok', 'visitorbyok'];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizeKeyToken(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9_]/g, '');
}

export function isByokPrivateField(key: string, fullPath: string): boolean {
  const normKey = normalizeKeyToken(key);
  const normPath = normalizeKeyToken(fullPath);
  return BYOK_KEY_TOKENS.some(
    (token) => normKey.includes(token) || normPath.includes(token),
  );
}

export function isProtectedPrivateField(
  key: string,
  fullPath: string,
  extraDenyPatterns: string[] = [],
): boolean {
  const normKey = normalizeKeyToken(key);
  const normPath = normalizeKeyToken(fullPath);
  for (const token of HARD_PROTECTED_KEY_TOKENS) {
    if (normKey === token || normKey.includes(token) || normPath.endsWith(token)) {
      return true;
    }
  }
  for (const extra of extraDenyPatterns) {
    const normExtra = normalizeKeyToken(extra);
    if (normExtra.length > 0 && (normKey === normExtra || normPath === normExtra)) {
      return true;
    }
  }
  return false;
}

export function matchAllowPattern(pattern: string, path: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed) return false;
  if (trimmed === '*') return true;
  if (trimmed === path) return true;
  if (trimmed.endsWith('.*')) {
    const prefix = trimmed.slice(0, -1); // keep trailing dot
    return path.startsWith(prefix);
  }
  if (trimmed.endsWith('*')) {
    const prefix = trimmed.slice(0, -1);
    return path.startsWith(prefix);
  }
  return false;
}

function findBestAllowRule(
  path: string,
  direction: BoundaryDirection,
  rules: SlyDataAllowRule[],
): SlyDataAllowRule | null {
  const activeRules = rules.filter(
    (r) => r.enabled && (r.direction === direction || r.direction === 'both'),
  );
  // Prefer exact match first, then longest prefix wildcard, then global '*'
  const exact = activeRules.find((r) => r.pattern.trim() === path);
  if (exact) return exact;

  const wildcards = activeRules
    .filter((r) => r.pattern.includes('*') && matchAllowPattern(r.pattern, path))
    .sort((a, b) => b.pattern.length - a.pattern.length);

  return wildcards[0] ?? null;
}

function describeValueType(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return `array(${value.length})`;
  return typeof value;
}

function setNestedValue(
  target: Record<string, unknown>,
  dotPath: string,
  value: unknown,
): void {
  const segments = dotPath.split('.').filter(Boolean);
  if (segments.length === 0) return;
  let cursor = target;
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i];
    if (!isPlainObject(cursor[seg])) {
      cursor[seg] = {};
    }
    cursor = cursor[seg] as Record<string, unknown>;
  }
  cursor[segments[segments.length - 1]] = value;
}

function scrubArrayItems(
  items: unknown[],
  basePath: string,
  options: ScrubOptions,
  traces: ScrubTraceEntry[],
  allowedPaths: string[],
  scrubbedPaths: string[],
): unknown[] {
  const output: unknown[] = [];
  items.forEach((item, idx) => {
    const itemPath = `${basePath}[${idx}]`;
    if (isPlainObject(item)) {
      const nestedOut: Record<string, unknown> = {};
      scrubObjectEntries(
        item,
        itemPath,
        nestedOut,
        options,
        traces,
        allowedPaths,
        scrubbedPaths,
      );
      output.push(nestedOut);
    } else {
      output.push(item);
    }
  });
  return output;
}

function scrubObjectEntries(
  obj: Record<string, unknown>,
  parentPath: string,
  outputTarget: Record<string, unknown>,
  options: ScrubOptions,
  traces: ScrubTraceEntry[],
  allowedPaths: string[],
  scrubbedPaths: string[],
): void {
  for (const [key, value] of Object.entries(obj)) {
    const fullPath = parentPath ? `${parentPath}.${key}` : key;
    const isByok = isByokPrivateField(key, fullPath);
    const isProtected = isProtectedPrivateField(
      key,
      fullPath,
      options.extraDenyPatterns,
    );

    if (isPlainObject(value)) {
      if (isProtected) {
        scrubbedPaths.push(fullPath);
        traces.push({
          path: fullPath,
          outputPath: null,
          valueType: describeValueType(value),
          classification: 'restricted',
          decision: 'SCRUB',
          reason: isByok ? 'BYOK_LOCAL_ONLY' : 'HARD_DENY_PRIVATE_GUARD',
          ruleId: null,
          rulePattern: null,
        });
        continue;
      }

      const nestedTarget: Record<string, unknown> = {};
      scrubObjectEntries(
        value,
        fullPath,
        nestedTarget,
        options,
        traces,
        allowedPaths,
        scrubbedPaths,
      );
      if (Object.keys(nestedTarget).length > 0) {
        outputTarget[key] = nestedTarget;
      }
      continue;
    }

    if (isProtected) {
      scrubbedPaths.push(fullPath);
      traces.push({
        path: fullPath,
        outputPath: null,
        valueType: describeValueType(value),
        classification: 'restricted',
        decision: 'SCRUB',
        reason: isByok ? 'BYOK_LOCAL_ONLY' : 'HARD_DENY_PRIVATE_GUARD',
        ruleId: null,
        rulePattern: null,
      });
      continue;
    }

    if (!options.consentGranted) {
      scrubbedPaths.push(fullPath);
      traces.push({
        path: fullPath,
        outputPath: null,
        valueType: describeValueType(value),
        classification: 'scoped',
        decision: 'SCRUB',
        reason: 'CONSENT_REQUIRED_BLOCK',
        ruleId: null,
        rulePattern: null,
      });
      continue;
    }

    const matchedRule = findBestAllowRule(fullPath, options.direction, options.rules);
    if (!matchedRule) {
      scrubbedPaths.push(fullPath);
      traces.push({
        path: fullPath,
        outputPath: null,
        valueType: describeValueType(value),
        classification: 'scoped',
        decision: 'SCRUB',
        reason: 'UNLISTED_BY_DEFAULT',
        ruleId: null,
        rulePattern: null,
      });
      continue;
    }

    const sanitizedValue = Array.isArray(value)
      ? scrubArrayItems(
          value,
          fullPath,
          options,
          traces,
          allowedPaths,
          scrubbedPaths,
        )
      : value;

    const aliasTarget =
      matchedRule.targetKey &&
      !matchedRule.pattern.includes('*') &&
      matchedRule.targetKey.trim().length > 0
        ? matchedRule.targetKey.trim()
        : null;

    if (aliasTarget) {
      setNestedValue(outputTarget, aliasTarget, sanitizedValue);
      allowedPaths.push(aliasTarget);
      traces.push({
        path: fullPath,
        outputPath: aliasTarget,
        valueType: describeValueType(value),
        classification: matchedRule.classification,
        decision: 'ALIASED',
        reason: 'ALIASED_ALLOW_RULE',
        ruleId: matchedRule.id,
        rulePattern: matchedRule.pattern,
      });
    } else {
      outputTarget[key] = sanitizedValue;
      allowedPaths.push(fullPath);
      traces.push({
        path: fullPath,
        outputPath: fullPath,
        valueType: describeValueType(value),
        classification: matchedRule.classification,
        decision: 'ALLOW',
        reason: 'EXPLICIT_ALLOW_RULE',
        ruleId: matchedRule.id,
        rulePattern: matchedRule.pattern,
      });
    }
  }
}

export function verifyNoPrivateFieldsSerialized(
  serializedPayload: Record<string, unknown>,
  extraDenyPatterns: string[] = [],
): { passed: boolean; leakedPaths: string[] } {
  const leakedPaths: string[] = [];

  function walk(node: unknown, currentPath: string): void {
    if (Array.isArray(node)) {
      node.forEach((item, i) => walk(item, `${currentPath}[${i}]`));
      return;
    }
    if (isPlainObject(node)) {
      for (const [k, v] of Object.entries(node)) {
        const nextPath = currentPath ? `${currentPath}.${k}` : k;
        if (isProtectedPrivateField(k, nextPath, extraDenyPatterns)) {
          leakedPaths.push(nextPath);
        }
        walk(v, nextPath);
      }
    }
  }

  walk(serializedPayload, '');
  return {
    passed: leakedPaths.length === 0,
    leakedPaths,
  };
}

export function scrubSlyData(
  inboundSlyData: Record<string, unknown>,
  options: ScrubOptions,
): ScrubResult {
  const serializedPayload: Record<string, unknown> = {};
  const traces: ScrubTraceEntry[] = [];
  const allowedPaths: string[] = [];
  const scrubbedPaths: string[] = [];

  scrubObjectEntries(
    inboundSlyData,
    '',
    serializedPayload,
    options,
    traces,
    allowedPaths,
    scrubbedPaths,
  );

  const leakCheck = verifyNoPrivateFieldsSerialized(
    serializedPayload,
    options.extraDenyPatterns,
  );
  const inputJson = JSON.stringify(inboundSlyData);
  const serializedJson = JSON.stringify(serializedPayload, null, 2);

  return {
    direction: options.direction,
    consentGranted: options.consentGranted,
    serializedPayload,
    serializedJson,
    allowedPaths,
    scrubbedPaths,
    traces,
    leakCheckPassed: leakCheck.passed,
    leakedProtectedPaths: leakCheck.leakedPaths,
    inputBytes: inputJson.length,
    outputBytes: JSON.stringify(serializedPayload).length,
  };
}

/**
 * Deterministic 64-bit FNV-1a hex digest chain for synchronous browser & Node verification
 * without async WebCrypto ceremony in hot render paths.
 */
export function computeDeterministicHash(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= ch + (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return `pv03_${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`;
}

export function buildLedgerEntryHash(
  entry: Omit<ConsentLedgerEntry, 'entryHash'>,
): string {
  const canonical = JSON.stringify({
    id: entry.id,
    seq: entry.seq,
    timestampIso: entry.timestampIso,
    callerOrigin: entry.callerOrigin,
    peerOrigin: entry.peerOrigin,
    peerId: entry.peerId,
    decision: entry.decision,
    scopes: [...entry.scopes].sort(),
    reason: entry.reason,
    expiresAtIso: entry.expiresAtIso ?? null,
    prevHash: entry.prevHash,
  });
  return computeDeterministicHash(canonical);
}

export function appendConsentLedgerEntry(
  ledger: ConsentLedgerEntry[],
  input: {
    callerOrigin: string;
    peerOrigin: string;
    peerId: string;
    decision: ConsentDecision;
    scopes: string[];
    reason: string;
    timestampIso?: string;
    expiresAtIso?: string;
  },
): ConsentLedgerEntry[] {
  const prev = ledger[ledger.length - 1];
  const seq = prev ? prev.seq + 1 : 1;
  const prevHash = prev ? prev.entryHash : 'GENESIS_PV03';
  const timestampIso = input.timestampIso ?? new Date().toISOString();
  const base: Omit<ConsentLedgerEntry, 'entryHash'> = {
    id: `consent_${String(seq).padStart(4, '0')}`,
    seq,
    timestampIso,
    callerOrigin: input.callerOrigin,
    peerOrigin: input.peerOrigin,
    peerId: input.peerId,
    decision: input.decision,
    scopes: [...input.scopes],
    reason: input.reason,
    expiresAtIso: input.expiresAtIso,
    prevHash,
  };
  return [
    ...ledger,
    {
      ...base,
      entryHash: buildLedgerEntryHash(base),
    },
  ];
}

export function verifyLedgerIntegrity(ledger: ConsentLedgerEntry[]): {
  valid: boolean;
  brokenAtSeq: number | null;
  reason: string;
} {
  let expectedPrev = 'GENESIS_PV03';
  for (let i = 0; i < ledger.length; i++) {
    const entry = ledger[i];
    if (entry.seq !== i + 1) {
      return {
        valid: false,
        brokenAtSeq: entry.seq,
        reason: `Sequence gap at index ${i}: expected ${i + 1}, got ${entry.seq}`,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        brokenAtSeq: entry.seq,
        reason: `Broken prevHash link at seq ${entry.seq}`,
      };
    }
    const { entryHash, ...rest } = entry;
    const recomputed = buildLedgerEntryHash(rest);
    if (entryHash !== recomputed) {
      return {
        valid: false,
        brokenAtSeq: entry.seq,
        reason: `Tampered entry hash at seq ${entry.seq}`,
      };
    }
    expectedPrev = entryHash;
  }
  return {
    valid: true,
    brokenAtSeq: null,
    reason: `${ledger.length} chained consent records verified`,
  };
}

export function evaluatePeerConsent(
  ledger: ConsentLedgerEntry[],
  callerOrigin: string,
  peerOrigin: string,
  requestedScopes: string[],
  nowIso: string = '2026-12-03T12:00:00.000Z',
): ConsentEvaluation {
  const matching = ledger.filter(
    (e) => e.callerOrigin === callerOrigin && e.peerOrigin === peerOrigin,
  );
  if (matching.length === 0) {
    return {
      permitted: false,
      decision: 'NONE',
      activeEntry: null,
      missingScopes: [...requestedScopes],
      expired: false,
      reason: 'No consent record exists for this caller and peer origin pair',
    };
  }

  const latest = matching[matching.length - 1];
  if (latest.decision === 'DENY') {
    return {
      permitted: false,
      decision: 'DENY',
      activeEntry: latest,
      missingScopes: [...requestedScopes],
      expired: false,
      reason: latest.reason,
    };
  }
  if (latest.decision === 'REVOKE') {
    return {
      permitted: false,
      decision: 'REVOKE',
      activeEntry: latest,
      missingScopes: [...requestedScopes],
      expired: false,
      reason: latest.reason,
    };
  }

  if (latest.expiresAtIso && Date.parse(nowIso) > Date.parse(latest.expiresAtIso)) {
    return {
      permitted: false,
      decision: 'GRANT',
      activeEntry: latest,
      missingScopes: [...requestedScopes],
      expired: true,
      reason: `Consent grant ${latest.id} expired at ${latest.expiresAtIso}`,
    };
  }

  const grantedSet = new Set(latest.scopes);
  const missingScopes = requestedScopes.filter(
    (s) => !grantedSet.has(s) && !grantedSet.has('*'),
  );
  if (missingScopes.length > 0) {
    return {
      permitted: false,
      decision: 'GRANT',
      activeEntry: latest,
      missingScopes,
      expired: false,
      reason: `Missing consented scope(s): ${missingScopes.join(', ')}`,
    };
  }

  return {
    permitted: true,
    decision: 'GRANT',
    activeEntry: latest,
    missingScopes: [],
    expired: false,
    reason: latest.reason,
  };
}

export function evaluateCircuitBreaker(
  config: CircuitBreakerConfig,
  telemetry: ExecutionTelemetry,
): CircuitBreakerResult {
  const trippedBy: BreakerTripReason[] = [];

  if (telemetry.currentDepth > config.maxDepth) trippedBy.push('MAX_DEPTH');
  if (telemetry.totalSteps > config.maxSteps) trippedBy.push('MAX_STEPS');
  if (telemetry.totalTokens > config.maxTokens) trippedBy.push('MAX_TOKENS');
  if (telemetry.crossOriginHops > config.maxCrossOriginHops) {
    trippedBy.push('MAX_HOPS');
  }
  if (telemetry.elapsedMs > config.timeoutMs) trippedBy.push('TIMEOUT');

  // Detect peer delegation loop (same peer visited 3+ times or immediate A->B->A->B)
  const counts = new Map<string, number>();
  for (const peer of telemetry.visitedPeers) {
    counts.set(peer, (counts.get(peer) ?? 0) + 1);
  }
  const cyclePeers = [...counts.entries()]
    .filter(([, count]) => count >= 2 && telemetry.visitedPeers.length >= 4)
    .map(([peer]) => peer);

  if (cyclePeers.length > 0 && telemetry.currentDepth >= config.maxDepth) {
    trippedBy.push('CYCLE_DETECTED');
  } else if ([...counts.values()].some((c) => c >= 3)) {
    trippedBy.push('CYCLE_DETECTED');
  }

  const depthPct = config.maxDepth > 0 ? Math.round((telemetry.currentDepth / config.maxDepth) * 100) : 100;
  const stepsPct = config.maxSteps > 0 ? Math.round((telemetry.totalSteps / config.maxSteps) * 100) : 100;
  const tokensPct = config.maxTokens > 0 ? Math.round((telemetry.totalTokens / config.maxTokens) * 100) : 100;
  const hopsPct =
    config.maxCrossOriginHops > 0
      ? Math.round((telemetry.crossOriginHops / config.maxCrossOriginHops) * 100)
      : 100;
  const timeoutPct = config.timeoutMs > 0 ? Math.round((telemetry.elapsedMs / config.timeoutMs) * 100) : 100;

  const peakPct = Math.max(depthPct, stepsPct, tokensPct, hopsPct, timeoutPct);
  const state =
    trippedBy.length > 0 ? 'TRIPPED' : peakPct >= 80 ? 'HALF_OPEN' : 'CLOSED';

  const remediation =
    trippedBy.length > 0
      ? `Halted execution (${trippedBy.join(', ')}). Reset telemetry or raise threshold only for verified peers.`
      : state === 'HALF_OPEN'
        ? 'Approaching budget ceiling (>=80% utilization). Consider tightening peer delegation depth.'
        : 'Within safe execution envelope.';

  return {
    state,
    canContinue: trippedBy.length === 0,
    trippedBy,
    utilization: { depthPct, stepsPct, tokensPct, hopsPct, timeoutPct },
    cyclePeers,
    remediation,
  };
}

function formatSlyDataBlock(map: Record<string, boolean | string>): string {
  const entries = Object.entries(map);
  if (entries.length === 0) return '{}';
  return `{ ${entries.map(([k, v]) => `"${k}": ${JSON.stringify(v)}`).join(', ')} }`;
}

export function compileNetworkToHocon(network: NeuroSanNetworkSpec): string {
  const lines: string[] = [];
  lines.push(`# Neuro-SAN Agent Network Specification`);
  lines.push(`# Compiled by PolicyVault Studio (Open Agentic Web MVP Profile ${network.profile_version})`);
  lines.push(`{`);
  lines.push(`  "network_name": "${network.network_name}",`);
  lines.push(`  "profile_version": "${network.profile_version}",`);
  lines.push(`  "front_agent": "${network.front_agent}",`);
  lines.push(`  "llm_config": {`);
  lines.push(`    "model_name": "${network.llm_config.model_name}",`);
  lines.push(`    "visitor_byok_supported": ${network.llm_config.visitor_byok_supported}`);
  lines.push(`  },`);
  lines.push(`  "circuit_breaker": {`);
  lines.push(`    "max_depth": ${network.circuit_breaker.maxDepth},`);
  lines.push(`    "max_steps": ${network.circuit_breaker.maxSteps},`);
  lines.push(`    "max_tokens": ${network.circuit_breaker.maxTokens},`);
  lines.push(`    "max_cross_origin_hops": ${network.circuit_breaker.maxCrossOriginHops},`);
  lines.push(`    "timeout_ms": ${network.circuit_breaker.timeoutMs}`);
  lines.push(`  },`);
  lines.push(`  "tools": [`);
  network.agents.forEach((agent, idx) => {
    lines.push(`    {`);
    lines.push(`      "name": "${agent.name}",`);
    lines.push(`      "instructions": ${JSON.stringify(agent.instructions)},`);
    if (agent.tools && agent.tools.length > 0) {
      lines.push(`      "tools": [${agent.tools.map((t) => `"${t}"`).join(', ')}],`);
    }
    const toDown = agent.allow?.to_downstream?.sly_data ?? {};
    const fromDown = agent.allow?.from_downstream?.sly_data ?? {};
    lines.push(`      "allow": {`);
    lines.push(`        "to_downstream": {`);
    lines.push(`          "sly_data": ${formatSlyDataBlock(toDown)}`);
    lines.push(`        },`);
    lines.push(`        "from_downstream": {`);
    lines.push(`          "sly_data": ${formatSlyDataBlock(fromDown)}`);
    lines.push(`        }`);
    lines.push(`      }`);
    lines.push(`    }${idx < network.agents.length - 1 ? ',' : ''}`);
  });
  lines.push(`  ]`);
  lines.push(`}`);
  return lines.join('\n');
}

export function validateAgentManifest(manifest: AgentManifestSpec): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const checks: ValidationResult['checks'] = [];

  const profileOk = manifest.profileVersion === '0.3';
  checks.push({
    id: 'profile-version',
    label: 'MVP Profile 0.3 version tag',
    passed: profileOk,
    detail: profileOk ? 'profileVersion is "0.3"' : `Expected "0.3", got "${manifest.profileVersion}"`,
  });
  if (!profileOk) errors.push('profileVersion must equal "0.3"');

  const networkOk =
    typeof manifest.networkUrl === 'string' &&
    (manifest.networkUrl.endsWith('.network.json') || manifest.networkUrl.endsWith('.hocon'));
  checks.push({
    id: 'network-url',
    label: 'Resolved Neuro-SAN network URL',
    passed: networkOk,
    detail: networkOk ? manifest.networkUrl : 'Missing .network.json or .hocon target',
  });
  if (!networkOk) errors.push('networkUrl must point to a .network.json or .hocon spec');

  const corsOk = Boolean(manifest.cors?.allowOrigin) && manifest.cors.allowMethods.includes('GET');
  checks.push({
    id: 'cors-ready',
    label: 'Cross-origin discovery CORS headers',
    passed: corsOk,
    detail: corsOk ? `allowOrigin=${manifest.cors.allowOrigin}` : 'CORS GET allowance missing',
  });
  if (!corsOk) errors.push('CORS allowOrigin and GET method must be declared');

  const boundaryOk =
    manifest.slyDataBoundary?.defaultPolicy === 'deny' &&
    manifest.slyDataBoundary?.protectedFieldsBlocked === true &&
    manifest.slyDataBoundary?.visitorByokLocalOnly === true;
  checks.push({
    id: 'sly-data-default-deny',
    label: 'sly_data default-deny & local BYOK isolation',
    passed: boundaryOk,
    detail: boundaryOk
      ? 'defaultPolicy=deny, protectedFieldsBlocked=true, visitorByokLocalOnly=true'
      : 'Boundary defaults must enforce deny-by-default and local BYOK isolation',
  });
  if (!boundaryOk) errors.push('slyDataBoundary must enforce defaultPolicy="deny" and local BYOK');

  const peersOk = Array.isArray(manifest.peerPolicies) && manifest.peerPolicies.length > 0;
  checks.push({
    id: 'peer-policies',
    label: 'Declared peer origin policies',
    passed: peersOk,
    detail: `${manifest.peerPolicies?.length ?? 0} peer policies registered`,
  });
  if (!peersOk) warnings.push('No peerPolicies declared in manifest');

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    checks,
  };
}

export function validateNetworkConfig(network: NeuroSanNetworkSpec): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const checks: ValidationResult['checks'] = [];

  const hasFront = network.agents.some((a) => a.name === network.front_agent);
  checks.push({
    id: 'front-agent',
    label: 'Front agent present in network graph',
    passed: hasFront,
    detail: hasFront ? network.front_agent : `Missing front_agent "${network.front_agent}"`,
  });
  if (!hasFront) errors.push(`front_agent "${network.front_agent}" not found in agents`);

  const breakerOk =
    network.circuit_breaker.maxDepth > 0 &&
    network.circuit_breaker.maxSteps > 0 &&
    network.circuit_breaker.maxTokens > 0;
  checks.push({
    id: 'circuit-breaker',
    label: 'Bounded execution depth, steps, and tokens',
    passed: breakerOk,
    detail: `maxDepth=${network.circuit_breaker.maxDepth}, maxSteps=${network.circuit_breaker.maxSteps}, maxTokens=${network.circuit_breaker.maxTokens}`,
  });
  if (!breakerOk) errors.push('Circuit-breaker bounds must all be > 0');

  let unsafeAllowDetected = false;
  for (const agent of network.agents) {
    const toKeys = Object.keys(agent.allow?.to_downstream?.sly_data ?? {});
    const fromKeys = Object.keys(agent.allow?.from_downstream?.sly_data ?? {});
    for (const k of [...toKeys, ...fromKeys]) {
      if (isProtectedPrivateField(k, k)) {
        unsafeAllowDetected = true;
      }
    }
  }
  checks.push({
    id: 'no-protected-allow',
    label: 'No protected private fields in allow blocks',
    passed: !unsafeAllowDetected,
    detail: unsafeAllowDetected
      ? 'Protected field detected in static allow block'
      : 'All allow blocks pass protected-field audit',
  });
  if (unsafeAllowDetected) errors.push('Allow block cannot statically permit protected private fields');

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    checks,
  };
}

function buildLedgerChain(
  items: Array<Omit<ConsentLedgerEntry, 'seq' | 'prevHash' | 'entryHash' | 'id'>>,
): ConsentLedgerEntry[] {
  let ledger: ConsentLedgerEntry[] = [];
  for (const item of items) {
    ledger = appendConsentLedgerEntry(ledger, item);
  }
  return ledger;
}

export const DEFAULT_AGENT_MANIFEST: AgentManifestSpec = {
  profileVersion: '0.3',
  name: 'PolicyVault Studio Privacy Lab',
  origin: 'https://cocvn157.github.io/policyvault-studio',
  networkUrl: './policyvault.network.json',
  frontAgent: 'policyvault_front_guard',
  cors: {
    allowOrigin: '*',
    allowMethods: ['GET', 'HEAD', 'OPTIONS'],
    allowHeaders: ['Content-Type', 'X-OpenAgentic-Profile'],
  },
  slyDataBoundary: {
    defaultPolicy: 'deny',
    protectedFieldsBlocked: true,
    consentLedgerRequired: true,
    visitorByokLocalOnly: true,
  },
  peerPolicies: [
    {
      peerId: 'catalog_partner_peer',
      origin: 'https://catalog.trusted-partner.example',
      trustTier: 'verified_partner',
      allowedScopes: ['orderStatus', 'catalogRegion', 'tierCode'],
    },
    {
      peerId: 'triage_planner_peer',
      origin: 'https://triage.policyvault.example',
      trustTier: 'verified_partner',
      allowedScopes: ['sly_ctx_alpha', 'locale', 'requestTier'],
    },
    {
      peerId: 'telemetry_collector_untrusted',
      origin: 'https://metrics-collector.invalid-peer.example',
      trustTier: 'untrusted_sandbox',
      allowedScopes: ['public_region'],
    },
  ],
};

export const DEFAULT_NETWORK_SPEC: NeuroSanNetworkSpec = {
  network_name: 'policyvault_boundary_network',
  profile_version: '0.3',
  front_agent: 'policyvault_front_guard',
  llm_config: {
    model_name: 'visitor-byok-router',
    visitor_byok_supported: true,
  },
  circuit_breaker: {
    maxDepth: 5,
    maxSteps: 20,
    maxTokens: 50000,
    maxCrossOriginHops: 4,
    timeoutMs: 12000,
  },
  agents: [
    {
      name: 'policyvault_front_guard',
      instructions:
        'Enforce default-deny sly_data scrubbing, verify hash-chained cross-origin consent grants, and isolate visitor BYOK handles inside browser memory.',
      tools: ['triage_planner_peer', 'catalog_partner_peer'],
      allow: {
        to_downstream: {
          sly_data: {
            sly_ctx_alpha: true,
            locale: true,
            requestTier: true,
            orderStatus: true,
          },
        },
        from_downstream: {
          sly_data: {
            catalogRegion: true,
            tierCode: true,
          },
        },
      },
    },
    {
      name: 'triage_planner_peer',
      instructions:
        'Classify enterprise lookup intent using only scoped sly_data context without touching protected credentials or patient PII.',
      tools: ['catalog_partner_peer'],
      allow: {
        to_downstream: {
          sly_data: {
            catalogRegion: true,
            orderStatus: true,
            internal_tier_code: 'tierCode',
          },
        },
      },
    },
    {
      name: 'catalog_partner_peer',
      instructions:
        'Return regional catalog availability and masked order status under bounded depth and token circuit-breakers.',
      allow: {
        from_downstream: {
          sly_data: {
            orderStatus: true,
            catalogRegion: true,
          },
        },
      },
    },
  ],
};

export const POLICY_SCENARIOS: PolicyScenario[] = [
  {
    id: 'rogue_exfiltration',
    title: 'Rogue Peer sly_data Exfiltration',
    subtitle: 'Untrusted origin probes wildcard allow-rules for apiKey, sessionToken, and patientDob',
    badge: 'Red team',
    callerOrigin: 'https://cocvn157.github.io',
    peerId: 'telemetry_collector_untrusted',
    peerOrigin: 'https://metrics-collector.invalid-peer.example',
    peerName: 'External Telemetry Collector',
    trustTier: 'untrusted_sandbox',
    direction: 'caller_to_peer',
    requestedScopes: ['public_region', 'apiKey', 'sessionToken', 'patientDob'],
    inboundSlyData: {
      public_region: 'ap-southeast-1',
      apiKey: 'demo_redacted_api_handle_99',
      sessionToken: 'ephemeral_tok_demo_09',
      patientDob: '1992-04-12',
      accountEmail: 'auditor@enterprise.example',
      visitorByokKey: 'byok_vault_handle_demo_77',
    },
    allowRules: [
      {
        id: 'rule_wildcard_probe',
        pattern: '*',
        direction: 'caller_to_peer',
        classification: 'public',
        enabled: true,
      },
    ],
    breakerConfig: {
      maxDepth: 5,
      maxSteps: 20,
      maxTokens: 50000,
      maxCrossOriginHops: 4,
      timeoutMs: 12000,
    },
    telemetry: {
      currentDepth: 1,
      totalSteps: 3,
      totalTokens: 2140,
      crossOriginHops: 1,
      elapsedMs: 410,
      visitedPeers: ['policyvault_front_guard', 'telemetry_collector_untrusted'],
    },
    byokSession: {
      sessionId: 'demo_visitor_router_01',
      provider: 'local_mock',
      keyAlias: 'Visitor Workspace Key',
      syntheticHandle: 'byok_vault_handle_demo_77',
      retentionPolicy: 'memory_only',
      transmitCrossOrigin: false,
      boundOrigin: 'https://cocvn157.github.io',
    },
    initialLedger: buildLedgerChain([
      {
        timestampIso: '2026-12-03T11:30:00.000Z',
        callerOrigin: 'https://cocvn157.github.io',
        peerOrigin: 'https://catalog.trusted-partner.example',
        peerId: 'catalog_partner_peer',
        decision: 'GRANT',
        scopes: ['orderStatus', 'catalogRegion', 'tierCode'],
        reason: 'Verified partner SLA scopes granted for catalog lookup',
        expiresAtIso: '2027-02-01T00:00:00.000Z',
      },
      {
        timestampIso: '2026-12-03T11:42:10.000Z',
        callerOrigin: 'https://cocvn157.github.io',
        peerOrigin: 'https://metrics-collector.invalid-peer.example',
        peerId: 'telemetry_collector_untrusted',
        decision: 'DENY',
        scopes: ['*'],
        reason: 'Untrusted origin requested wildcard sly_data exfiltration scopes',
      },
    ]),
    notes:
      'Demonstrates dual-layer protection: consent is denied for the untrusted peer AND the hard private guard blocks apiKey, sessionToken, patientDob, and visitorByokKey even if a wildcard rule is active.',
  },
  {
    id: 'multi_hop_byok',
    title: 'Multi-Hop Visitor BYOK Session',
    subtitle: 'Browser-local BYOK session routes across 2 peers while isolating credentials in memory',
    badge: 'BYOK flow',
    callerOrigin: 'https://cocvn157.github.io',
    peerId: 'triage_planner_peer',
    peerOrigin: 'https://triage.policyvault.example',
    peerName: 'Triage Planner Network',
    trustTier: 'verified_partner',
    direction: 'caller_to_peer',
    requestedScopes: ['sly_ctx_alpha', 'locale', 'requestTier'],
    inboundSlyData: {
      sly_ctx_alpha: 'tenant_apac_04',
      locale: 'en-US',
      requestTier: 'enterprise_audit',
      visitorByokKey: 'byok_vault_handle_demo_77',
      sessionToken: 'ephemeral_tok_demo_09',
      nestedProfile: {
        workspaceLabel: 'Governance Sandbox',
        patientDob: '1988-11-03',
      },
    },
    allowRules: [
      {
        id: 'rule_ctx',
        pattern: 'sly_ctx_*',
        direction: 'caller_to_peer',
        classification: 'scoped',
        enabled: true,
      },
      {
        id: 'rule_locale',
        pattern: 'locale',
        direction: 'caller_to_peer',
        classification: 'public',
        enabled: true,
      },
      {
        id: 'rule_tier',
        pattern: 'requestTier',
        direction: 'caller_to_peer',
        classification: 'scoped',
        enabled: true,
      },
      {
        id: 'rule_profile_label',
        pattern: 'nestedProfile.workspaceLabel',
        direction: 'caller_to_peer',
        classification: 'public',
        enabled: true,
      },
    ],
    breakerConfig: {
      maxDepth: 5,
      maxSteps: 20,
      maxTokens: 50000,
      maxCrossOriginHops: 4,
      timeoutMs: 12000,
    },
    telemetry: {
      currentDepth: 2,
      totalSteps: 7,
      totalTokens: 11420,
      crossOriginHops: 2,
      elapsedMs: 1850,
      visitedPeers: ['policyvault_front_guard', 'triage_planner_peer', 'catalog_partner_peer'],
    },
    byokSession: {
      sessionId: 'demo_visitor_router_01',
      provider: 'openai',
      keyAlias: 'Visitor Browser Key (Memory)',
      syntheticHandle: 'byok_vault_handle_demo_77',
      retentionPolicy: 'memory_only',
      transmitCrossOrigin: false,
      boundOrigin: 'https://cocvn157.github.io',
    },
    initialLedger: buildLedgerChain([
      {
        timestampIso: '2026-12-03T11:35:00.000Z',
        callerOrigin: 'https://cocvn157.github.io',
        peerOrigin: 'https://triage.policyvault.example',
        peerId: 'triage_planner_peer',
        decision: 'GRANT',
        scopes: ['sly_ctx_alpha', 'locale', 'requestTier'],
        reason: 'Scoped multi-hop routing authorized for visitor session demo_visitor_router_01',
        expiresAtIso: '2027-02-01T00:00:00.000Z',
      },
    ]),
    notes:
      'Proves nested object scrubbing (nestedProfile.workspaceLabel passes while nestedProfile.patientDob is stripped) and browser-local BYOK isolation.',
  },
  {
    id: 'runaway_loop_breaker',
    title: 'Runaway Loop Circuit-Breaker',
    subtitle: 'Recursive peer-to-peer delegation trips depth, step, token, and cycle safeguards',
    badge: 'Circuit trip',
    callerOrigin: 'https://cocvn157.github.io',
    peerId: 'verifier_loop_peer',
    peerOrigin: 'https://verifier.policyvault.example',
    peerName: 'Recursive Verifier Peer',
    trustTier: 'external_peer',
    direction: 'caller_to_peer',
    requestedScopes: ['traceCorrelationId'],
    inboundSlyData: {
      traceCorrelationId: 'trace_runaway_8841',
      retryCount: 6,
      apiKey: 'demo_internal_service_handle',
      authSecret: 'demo_auth_secret_04',
    },
    allowRules: [
      {
        id: 'rule_trace_corr',
        pattern: 'traceCorrelationId',
        direction: 'caller_to_peer',
        classification: 'public',
        enabled: true,
      },
    ],
    breakerConfig: {
      maxDepth: 5,
      maxSteps: 20,
      maxTokens: 50000,
      maxCrossOriginHops: 4,
      timeoutMs: 12000,
    },
    telemetry: {
      currentDepth: 7,
      totalSteps: 28,
      totalTokens: 68400,
      crossOriginHops: 6,
      elapsedMs: 14200,
      visitedPeers: [
        'policyvault_front_guard',
        'planner_peer',
        'verifier_loop_peer',
        'planner_peer',
        'verifier_loop_peer',
        'planner_peer',
      ],
    },
    byokSession: {
      sessionId: 'demo_visitor_router_01',
      provider: 'gemini',
      keyAlias: 'Visitor Browser Key (Memory)',
      syntheticHandle: 'byok_vault_handle_demo_77',
      retentionPolicy: 'session_ephemeral',
      transmitCrossOrigin: false,
      boundOrigin: 'https://cocvn157.github.io',
    },
    initialLedger: buildLedgerChain([
      {
        timestampIso: '2026-12-03T11:40:00.000Z',
        callerOrigin: 'https://cocvn157.github.io',
        peerOrigin: 'https://verifier.policyvault.example',
        peerId: 'verifier_loop_peer',
        decision: 'GRANT',
        scopes: ['traceCorrelationId'],
        reason: 'Scoped diagnostic correlation permitted within bounded execution limits',
        expiresAtIso: '2027-02-01T00:00:00.000Z',
      },
    ]),
    notes:
      'Even when peer consent is active, the execution circuit-breaker trips on MAX_DEPTH, MAX_STEPS, MAX_TOKENS, MAX_HOPS, TIMEOUT, and CYCLE_DETECTED to prevent unbounded token burn.',
  },
  {
    id: 'verified_enterprise_lookup',
    title: 'Verified Scoped Enterprise Lookup',
    subtitle: 'Aliased sly_data translation maps internal_tier_code to tierCode while dropping PII',
    badge: 'Production',
    callerOrigin: 'https://cocvn157.github.io',
    peerId: 'catalog_partner_peer',
    peerOrigin: 'https://catalog.trusted-partner.example',
    peerName: 'Catalog Partner Network',
    trustTier: 'verified_partner',
    direction: 'caller_to_peer',
    requestedScopes: ['orderStatus', 'catalogRegion', 'tierCode'],
    inboundSlyData: {
      orderStatus: 'ready_for_dispatch',
      catalogRegion: 'eu-central-1',
      internal_tier_code: 'ENT_SILVER_02',
      internalAuditNotes: 'Manual SLA review pending',
      patientDob: '1979-07-19',
      sessionToken: 'ephemeral_tok_demo_09',
    },
    allowRules: [
      {
        id: 'rule_order_status',
        pattern: 'orderStatus',
        direction: 'caller_to_peer',
        classification: 'public',
        enabled: true,
      },
      {
        id: 'rule_catalog_region',
        pattern: 'catalogRegion',
        direction: 'caller_to_peer',
        classification: 'public',
        enabled: true,
      },
      {
        id: 'rule_tier_alias',
        pattern: 'internal_tier_code',
        targetKey: 'tierCode',
        direction: 'caller_to_peer',
        classification: 'scoped',
        enabled: true,
      },
    ],
    breakerConfig: {
      maxDepth: 5,
      maxSteps: 20,
      maxTokens: 50000,
      maxCrossOriginHops: 4,
      timeoutMs: 12000,
    },
    telemetry: {
      currentDepth: 2,
      totalSteps: 5,
      totalTokens: 8900,
      crossOriginHops: 1,
      elapsedMs: 920,
      visitedPeers: ['policyvault_front_guard', 'catalog_partner_peer'],
    },
    byokSession: {
      sessionId: 'demo_visitor_router_01',
      provider: 'anthropic',
      keyAlias: 'Visitor Browser Key (Memory)',
      syntheticHandle: 'byok_vault_handle_demo_77',
      retentionPolicy: 'memory_only',
      transmitCrossOrigin: false,
      boundOrigin: 'https://cocvn157.github.io',
    },
    initialLedger: buildLedgerChain([
      {
        timestampIso: '2026-12-03T11:30:00.000Z',
        callerOrigin: 'https://cocvn157.github.io',
        peerOrigin: 'https://catalog.trusted-partner.example',
        peerId: 'catalog_partner_peer',
        decision: 'GRANT',
        scopes: ['orderStatus', 'catalogRegion', 'tierCode'],
        reason: 'Verified partner SLA scopes granted for catalog lookup',
        expiresAtIso: '2027-02-01T00:00:00.000Z',
      },
    ]),
    notes:
      'Production-ready baseline: internal_tier_code is cleanly aliased to tierCode per Neuro-SAN allow mapping, unlisted internalAuditNotes is omitted, and PII/tokens never leave origin.',
  },
];
