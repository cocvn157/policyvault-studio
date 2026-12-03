import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  Copy,
  Download,
  EyeOff,
  FileCode2,
  KeyRound,
  Lock,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import {
  appendConsentLedgerEntry,
  compileNetworkToHocon,
  DEFAULT_AGENT_MANIFEST,
  DEFAULT_NETWORK_SPEC,
  evaluateCircuitBreaker,
  evaluatePeerConsent,
  POLICY_SCENARIOS,
  scrubSlyData,
  validateAgentManifest,
  validateNetworkConfig,
  verifyLedgerIntegrity,
  type AgentManifestSpec,
  type BoundaryDirection,
  type CircuitBreakerConfig,
  type ConsentLedgerEntry,
  type ExecutionTelemetry,
  type NeuroSanNetworkSpec,
  type PolicyScenario,
  type SlyDataAllowRule,
  type VisitorByokSession,
} from '@shared/policyVault';

type WorkspaceTab = 'boundary' | 'ledger' | 'byok' | 'manifest';

function PolicyVaultMark() {
  return (
    <svg
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <rect
        x="2"
        y="2"
        width="20"
        height="20"
        rx="5"
        fill="#0F766E"
      />
      <path
        d="M8.5 11V9.25C8.5 7.455 9.955 6 11.75 6H12.25C14.045 6 15.5 7.455 15.5 9.25V11"
        stroke="#FFFFFF"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
      <rect
        x="7"
        y="11"
        width="10"
        height="7"
        rx="2"
        fill="#FFFFFF"
      />
      <circle cx="12" cy="14.5" r="1.2" fill="#0F766E" />
    </svg>
  );
}

function decisionTagClass(decision: 'ALLOW' | 'ALIASED' | 'SCRUB'): string {
  if (decision === 'ALLOW') return 'tag positive';
  if (decision === 'ALIASED') return 'tag accent';
  return 'tag negative';
}

function formatDecisionLabel(decision: 'ALLOW' | 'ALIASED' | 'SCRUB'): string {
  if (decision === 'ALLOW') return 'Allow';
  if (decision === 'ALIASED') return 'Aliased';
  return 'Scrub';
}

function formatReasonLabel(reason: string): string {
  switch (reason) {
    case 'EXPLICIT_ALLOW_RULE':
      return 'Explicit allow rule';
    case 'ALIASED_ALLOW_RULE':
      return 'Aliased allow rule';
    case 'HARD_DENY_PRIVATE_GUARD':
      return 'Hard private guard';
    case 'UNLISTED_BY_DEFAULT':
      return 'Unlisted default-deny';
    case 'CONSENT_REQUIRED_BLOCK':
      return 'Consent not granted';
    case 'BYOK_LOCAL_ONLY':
      return 'BYOK local-only vault';
    default:
      return reason;
  }
}

export default function App() {
  const initialScenario: PolicyScenario = POLICY_SCENARIOS[0];

  const [scenarioId, setScenarioId] = useState<string>(initialScenario.id);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('boundary');
  const [direction, setDirection] = useState<BoundaryDirection>(initialScenario.direction);
  const [inboundJson, setInboundJson] = useState<string>(
    JSON.stringify(initialScenario.inboundSlyData, null, 2),
  );
  const [allowRules, setAllowRules] = useState<SlyDataAllowRule[]>(initialScenario.allowRules);
  const [breakerConfig, setBreakerConfig] = useState<CircuitBreakerConfig>(
    initialScenario.breakerConfig,
  );
  const [telemetry, setTelemetry] = useState<ExecutionTelemetry>(initialScenario.telemetry);
  const [ledger, setLedger] = useState<ConsentLedgerEntry[]>(initialScenario.initialLedger);
  const [byokSession, setByokSession] = useState<VisitorByokSession>(initialScenario.byokSession);
  const [byokModalOpen, setByokModalOpen] = useState<boolean>(false);
  const [tamperSimulated, setTamperSimulated] = useState<boolean>(false);
  const [auditMessage, setAuditMessage] = useState<string>(
    'Boundary policy active across caller and peer origins',
  );
  const [copiedHocon, setCopiedHocon] = useState<boolean>(false);

  // Rule builder inputs
  const [newRulePattern, setNewRulePattern] = useState<string>('');
  const [newRuleAlias, setNewRuleAlias] = useState<string>('');
  const [newRuleDirection, setNewRuleDirection] = useState<BoundaryDirection | 'both'>(
    'caller_to_peer',
  );

  // Live fetched conformance artifacts
  const [liveManifest, setLiveManifest] = useState<AgentManifestSpec>(DEFAULT_AGENT_MANIFEST);
  const [liveNetwork, setLiveNetwork] = useState<NeuroSanNetworkSpec>(DEFAULT_NETWORK_SPEC);
  const [manifestFetchOk, setManifestFetchOk] = useState<boolean | null>(null);

  useEffect(() => {
    let cancelled = false;
    async function loadConformanceArtifacts() {
      try {
        const [mRes, nRes] = await Promise.all([
          fetch('./agent-manifest.json'),
          fetch('./policyvault.network.json'),
        ]);
        if (!cancelled && mRes.ok && nRes.ok) {
          const mJson = (await mRes.json()) as AgentManifestSpec;
          const nJson = (await nRes.json()) as NeuroSanNetworkSpec;
          setLiveManifest(mJson);
          setLiveNetwork(nJson);
          setManifestFetchOk(true);
        } else if (!cancelled) {
          setManifestFetchOk(false);
        }
      } catch {
        if (!cancelled) {
          setManifestFetchOk(false);
        }
      }
    }
    void loadConformanceArtifacts();
    return () => {
      cancelled = true;
    };
  }, []);

  const currentScenario = useMemo(
    () => POLICY_SCENARIOS.find((s) => s.id === scenarioId) ?? POLICY_SCENARIOS[0],
    [scenarioId],
  );

  function selectScenario(nextId: string) {
    const next = POLICY_SCENARIOS.find((s) => s.id === nextId);
    if (!next) return;
    setScenarioId(next.id);
    setDirection(next.direction);
    setInboundJson(JSON.stringify(next.inboundSlyData, null, 2));
    setAllowRules(next.allowRules);
    setBreakerConfig(next.breakerConfig);
    setTelemetry(next.telemetry);
    setLedger(next.initialLedger);
    setByokSession(next.byokSession);
    setTamperSimulated(false);
    setAuditMessage(`Loaded scenario: ${next.title}`);
  }

  const parsedInbound = useMemo<{ data: Record<string, unknown>; parseError: string | null }>(() => {
    try {
      const parsed = JSON.parse(inboundJson) as unknown;
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        return { data: {}, parseError: 'Inbound sly_data must be a JSON object' };
      }
      return { data: parsed as Record<string, unknown>, parseError: null };
    } catch (err) {
      return {
        data: {},
        parseError: err instanceof Error ? err.message : 'Invalid JSON syntax',
      };
    }
  }, [inboundJson]);

  const displayedLedger = useMemo(() => {
    if (!tamperSimulated || ledger.length === 0) return ledger;
    return ledger.map((entry, idx) =>
      idx === 0 ? { ...entry, scopes: [...entry.scopes, 'tampered_wildcard'] } : entry,
    );
  }, [ledger, tamperSimulated]);

  const ledgerIntegrity = useMemo(
    () => verifyLedgerIntegrity(displayedLedger),
    [displayedLedger],
  );

  const consentEval = useMemo(
    () =>
      evaluatePeerConsent(
        displayedLedger,
        currentScenario.callerOrigin,
        currentScenario.peerOrigin,
        currentScenario.requestedScopes,
      ),
    [displayedLedger, currentScenario],
  );

  const breakerResult = useMemo(
    () => evaluateCircuitBreaker(breakerConfig, telemetry),
    [breakerConfig, telemetry],
  );

  const effectiveConsentGranted =
    consentEval.permitted && ledgerIntegrity.valid && breakerResult.canContinue;

  const scrubResult = useMemo(
    () =>
      scrubSlyData(parsedInbound.data, {
        direction,
        consentGranted: effectiveConsentGranted,
        rules: allowRules,
      }),
    [parsedInbound.data, direction, effectiveConsentGranted, allowRules],
  );

  const syncedNetworkSpec = useMemo<NeuroSanNetworkSpec>(
    () => ({
      ...liveNetwork,
      circuit_breaker: breakerConfig,
    }),
    [liveNetwork, breakerConfig],
  );

  const manifestValidation = useMemo(
    () => validateAgentManifest(liveManifest),
    [liveManifest],
  );

  const networkValidation = useMemo(
    () => validateNetworkConfig(syncedNetworkSpec),
    [syncedNetworkSpec],
  );

  const compiledHocon = useMemo(
    () => compileNetworkToHocon(syncedNetworkSpec),
    [syncedNetworkSpec],
  );

  function handleGrantConsent() {
    setTamperSimulated(false);
    const updated = appendConsentLedgerEntry(ledger, {
      callerOrigin: currentScenario.callerOrigin,
      peerOrigin: currentScenario.peerOrigin,
      peerId: currentScenario.peerId,
      decision: 'GRANT',
      scopes: currentScenario.requestedScopes,
      reason: `Operator granted scoped access (${currentScenario.requestedScopes.join(', ')})`,
      expiresAtIso: '2027-02-01T00:00:00.000Z',
    });
    setLedger(updated);
    setAuditMessage(`Consent granted in ledger seq #${updated.length} for ${currentScenario.peerId}`);
  }

  function handleDenyConsent() {
    setTamperSimulated(false);
    const updated = appendConsentLedgerEntry(ledger, {
      callerOrigin: currentScenario.callerOrigin,
      peerOrigin: currentScenario.peerOrigin,
      peerId: currentScenario.peerId,
      decision: 'DENY',
      scopes: currentScenario.requestedScopes,
      reason: 'Operator denied cross-origin sly_data transmission',
    });
    setLedger(updated);
    setAuditMessage(`Consent denied in ledger seq #${updated.length} for ${currentScenario.peerId}`);
  }

  function handleRevokeConsent() {
    setTamperSimulated(false);
    const updated = appendConsentLedgerEntry(ledger, {
      callerOrigin: currentScenario.callerOrigin,
      peerOrigin: currentScenario.peerOrigin,
      peerId: currentScenario.peerId,
      decision: 'REVOKE',
      scopes: currentScenario.requestedScopes,
      reason: 'Operator revoked prior peer consent grant',
    });
    setLedger(updated);
    setAuditMessage(`Consent revoked in ledger seq #${updated.length}`);
  }

  function handleInjectField(fieldKey: string, fieldValue: string) {
    const next = { ...parsedInbound.data, [fieldKey]: fieldValue };
    setInboundJson(JSON.stringify(next, null, 2));
    setAuditMessage(`Injected "${fieldKey}" probe into inbound sly_data`);
  }

  function handleResetPayload() {
    setInboundJson(JSON.stringify(currentScenario.inboundSlyData, null, 2));
    setAuditMessage('Reset inbound sly_data to scenario baseline');
  }

  function handleRunBoundaryAudit() {
    if (parsedInbound.parseError) {
      setAuditMessage(`Audit blocked: ${parsedInbound.parseError}`);
      return;
    }
    const statusText = scrubResult.leakCheckPassed
      ? `Audit passed: ${scrubResult.scrubbedPaths.length} fields scrubbed, 0 private keys serialized`
      : `Leak detected: ${scrubResult.leakedProtectedPaths.join(', ')}`;
    setAuditMessage(statusText);
  }

  function handleAddAllowRule() {
    const pattern = newRulePattern.trim();
    if (!pattern) return;
    const rule: SlyDataAllowRule = {
      id: `rule_custom_${Date.now().toString(36)}`,
      pattern,
      targetKey: newRuleAlias.trim() || undefined,
      direction: newRuleDirection,
      classification: 'scoped',
      enabled: true,
    };
    setAllowRules((prev) => [...prev, rule]);
    setNewRulePattern('');
    setNewRuleAlias('');
    setAuditMessage(`Added allow rule "${pattern}"`);
  }

  function handleToggleRule(ruleId: string) {
    setAllowRules((prev) =>
      prev.map((r) => (r.id === ruleId ? { ...r, enabled: !r.enabled } : r)),
    );
  }

  function handleDeleteRule(ruleId: string) {
    setAllowRules((prev) => prev.filter((r) => r.id !== ruleId));
  }

  function handleCopyHocon() {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(compiledHocon);
    }
    setCopiedHocon(true);
    setTimeout(() => setCopiedHocon(false), 1800);
  }

  function handleDownloadFile(filename: string, content: string, mimeType: string) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  const peakUtilization = Math.max(
    breakerResult.utilization.depthPct,
    breakerResult.utilization.stepsPct,
    breakerResult.utilization.tokensPct,
    breakerResult.utilization.hopsPct,
  );

  const consentTag = !ledgerIntegrity.valid
    ? { label: 'Chain tampered', cls: 'tag negative' }
    : consentEval.permitted
      ? { label: 'Granted', cls: 'tag positive' }
      : consentEval.decision === 'DENY'
        ? { label: 'Denied', cls: 'tag negative' }
        : consentEval.decision === 'REVOKE'
          ? { label: 'Revoked', cls: 'tag warning' }
          : { label: 'Unapproved', cls: 'tag warning' };

  const breakerTag =
    breakerResult.state === 'TRIPPED'
      ? { label: 'Tripped', cls: 'tag negative' }
      : breakerResult.state === 'HALF_OPEN'
        ? { label: 'Half-open', cls: 'tag warning' }
        : { label: 'Closed', cls: 'tag positive' };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-group">
            <PolicyVaultMark />
            <div>
              <h1 className="brand-title">PolicyVault Studio</h1>
              <div className="brand-meta">
                <span className="mono">MVP Profile 0.3</span>
                <span>·</span>
                <span>
                  {manifestFetchOk === true
                    ? 'agent-manifest.json verified'
                    : manifestFetchOk === false
                      ? 'Local spec fallback'
                      : 'Loading manifest'}
                </span>
              </div>
            </div>
          </div>

          <div className="topbar-actions">
            <button
              type="button"
              className="btn"
              onClick={() => setByokModalOpen(true)}
            >
              <KeyRound size={16} strokeWidth={1.5} />
              <span>Visitor BYOK</span>
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleRunBoundaryAudit}
            >
              <Play size={16} strokeWidth={1.5} />
              <span>Run boundary audit</span>
            </button>
          </div>
        </div>
      </header>

      <main className="main-container">
        {/* Summary Stats */}
        <section className="stats-grid" aria-label="Boundary summary metrics">
          <div className="stat-card">
            <div className="stat-label">Fields scrubbed</div>
            <div className="stat-value-row">
              <span className="stat-value accent tabular">
                {scrubResult.scrubbedPaths.length}
              </span>
              <span className="panel-subtitle mono">
                / {scrubResult.traces.length} total
              </span>
            </div>
            <div className="stat-meta">
              {scrubResult.leakCheckPassed
                ? '0 private fields serialized'
                : `${scrubResult.leakedProtectedPaths.length} leak detected`}
            </div>
          </div>

          <div className="stat-card">
            <div className="stat-label">Peer consent</div>
            <div className="stat-value-row">
              <span
                className={`stat-value ${consentEval.permitted && ledgerIntegrity.valid ? 'positive' : 'negative'}`}
              >
                {!ledgerIntegrity.valid
                  ? 'Invalid'
                  : consentEval.permitted
                    ? 'Granted'
                    : consentEval.decision === 'NONE'
                      ? 'Unapproved'
                      : consentEval.decision === 'DENY'
                        ? 'Denied'
                        : 'Revoked'}
              </span>
            </div>
            <div className="stat-meta mono">
              Ledger seq #{displayedLedger.length} · {currentScenario.peerId}
            </div>
          </div>

          <div className="stat-card">
            <div className="stat-label">Circuit breaker</div>
            <div className="stat-value-row">
              <span
                className={`stat-value ${breakerResult.state === 'TRIPPED' ? 'negative' : ''}`}
              >
                {breakerResult.state === 'TRIPPED'
                  ? 'Tripped'
                  : breakerResult.state === 'HALF_OPEN'
                    ? 'Half-open'
                    : 'Closed'}
              </span>
            </div>
            <div className="stat-meta tabular">
              Depth {telemetry.currentDepth} / {breakerConfig.maxDepth} · Peak {peakUtilization}%
            </div>
          </div>

          <div className="stat-card">
            <div className="stat-label">Outbound payload</div>
            <div className="stat-value-row">
              <span className="stat-value tabular">{scrubResult.outputBytes} B</span>
              <span className="panel-subtitle mono">
                vs {scrubResult.inputBytes} B inbound
              </span>
            </div>
            <div className="stat-meta">
              {manifestValidation.valid && networkValidation.valid
                ? 'Manifest & HOCON valid'
                : 'Schema review required'}
            </div>
          </div>
        </section>

        {/* Main 2-column workspace */}
        <section className="workspace-grid">
          {/* Left Control Rail */}
          <aside className="sidebar-stack">
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">
                  <ShieldCheck size={16} strokeWidth={1.5} />
                  <span>Boundary scenarios</span>
                </h2>
              </div>
              <div className="scenario-list">
                {POLICY_SCENARIOS.map((item) => {
                  const isActive = item.id === currentScenario.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className={`scenario-item ${isActive ? 'active' : ''}`}
                      onClick={() => selectScenario(item.id)}
                    >
                      <div className="scenario-item-top">
                        <span className="scenario-item-title">{item.title}</span>
                        <span className="tag">{item.badge}</span>
                      </div>
                      <span className="scenario-item-sub">{item.subtitle}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">
                  <SlidersHorizontal size={16} strokeWidth={1.5} />
                  <span>Circuit-breaker limits</span>
                </h2>
                <span className={breakerTag.cls}>
                  <span
                    className={`status-dot ${
                      breakerResult.state === 'TRIPPED'
                        ? 'negative'
                        : breakerResult.state === 'HALF_OPEN'
                          ? 'warning'
                          : 'positive'
                    }`}
                  />
                  {breakerTag.label}
                </span>
              </div>

              <div className="control-list">
                <div className="slider-row">
                  <div className="slider-label-row">
                    <label htmlFor="slider-depth">Max depth</label>
                    <span className="mono">
                      {telemetry.currentDepth} / {breakerConfig.maxDepth}
                    </span>
                  </div>
                  <input
                    id="slider-depth"
                    className="slider-input"
                    type="range"
                    min={1}
                    max={10}
                    value={breakerConfig.maxDepth}
                    onChange={(e) =>
                      setBreakerConfig((prev) => ({
                        ...prev,
                        maxDepth: Number(e.target.value),
                      }))
                    }
                  />
                  <div className="meter-track">
                    <div
                      className={`meter-fill ${
                        breakerResult.utilization.depthPct > 100
                          ? 'negative'
                          : breakerResult.utilization.depthPct >= 80
                            ? 'warning'
                            : ''
                      }`}
                      style={{
                        width: `${Math.min(100, breakerResult.utilization.depthPct)}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="slider-row">
                  <div className="slider-label-row">
                    <label htmlFor="slider-steps">Max steps</label>
                    <span className="mono">
                      {telemetry.totalSteps} / {breakerConfig.maxSteps}
                    </span>
                  </div>
                  <input
                    id="slider-steps"
                    className="slider-input"
                    type="range"
                    min={5}
                    max={40}
                    step={1}
                    value={breakerConfig.maxSteps}
                    onChange={(e) =>
                      setBreakerConfig((prev) => ({
                        ...prev,
                        maxSteps: Number(e.target.value),
                      }))
                    }
                  />
                  <div className="meter-track">
                    <div
                      className={`meter-fill ${
                        breakerResult.utilization.stepsPct > 100
                          ? 'negative'
                          : breakerResult.utilization.stepsPct >= 80
                            ? 'warning'
                            : ''
                      }`}
                      style={{
                        width: `${Math.min(100, breakerResult.utilization.stepsPct)}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="slider-row">
                  <div className="slider-label-row">
                    <label htmlFor="slider-tokens">Token budget</label>
                    <span className="mono">
                      {telemetry.totalTokens.toLocaleString()} /{' '}
                      {breakerConfig.maxTokens.toLocaleString()}
                    </span>
                  </div>
                  <input
                    id="slider-tokens"
                    className="slider-input"
                    type="range"
                    min={10000}
                    max={100000}
                    step={5000}
                    value={breakerConfig.maxTokens}
                    onChange={(e) =>
                      setBreakerConfig((prev) => ({
                        ...prev,
                        maxTokens: Number(e.target.value),
                      }))
                    }
                  />
                  <div className="meter-track">
                    <div
                      className={`meter-fill ${
                        breakerResult.utilization.tokensPct > 100
                          ? 'negative'
                          : breakerResult.utilization.tokensPct >= 80
                            ? 'warning'
                            : ''
                      }`}
                      style={{
                        width: `${Math.min(100, breakerResult.utilization.tokensPct)}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="slider-row">
                  <div className="slider-label-row">
                    <label htmlFor="slider-hops">Max cross-origin hops</label>
                    <span className="mono">
                      {telemetry.crossOriginHops} / {breakerConfig.maxCrossOriginHops}
                    </span>
                  </div>
                  <input
                    id="slider-hops"
                    className="slider-input"
                    type="range"
                    min={1}
                    max={10}
                    value={breakerConfig.maxCrossOriginHops}
                    onChange={(e) =>
                      setBreakerConfig((prev) => ({
                        ...prev,
                        maxCrossOriginHops: Number(e.target.value),
                      }))
                    }
                  />
                  <div className="meter-track">
                    <div
                      className={`meter-fill ${
                        breakerResult.utilization.hopsPct > 100
                          ? 'negative'
                          : breakerResult.utilization.hopsPct >= 80
                            ? 'warning'
                            : ''
                      }`}
                      style={{
                        width: `${Math.min(100, breakerResult.utilization.hopsPct)}%`,
                      }}
                    />
                  </div>
                </div>

                {breakerResult.trippedBy.length > 0 && (
                  <div className="notice-banner negative">
                    <div>
                      <strong>Breaker tripped:</strong>{' '}
                      <span className="mono">{breakerResult.trippedBy.join(', ')}</span>
                    </div>
                  </div>
                )}
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">
                  <Lock size={16} strokeWidth={1.5} />
                  <span>Peer consent gate</span>
                </h2>
                <span className={consentTag.cls}>{consentTag.label}</span>
              </div>
              <div className="control-list">
                <div className="panel-subtitle mono" style={{ wordBreak: 'break-all' }}>
                  {currentScenario.peerOrigin}
                </div>
                <div className="panel-subtitle">{consentEval.reason}</div>
                <div className="action-group">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={handleGrantConsent}
                  >
                    Grant scoped
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger-outline"
                    onClick={handleDenyConsent}
                  >
                    Deny peer
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={handleRevokeConsent}
                  >
                    Revoke
                  </button>
                </div>
              </div>
            </div>
          </aside>

          {/* Main Workspace Card */}
          <div className="main-card">
            <div className="tabs-bar">
              <div className="tabs-list" role="tablist" aria-label="Workspace views">
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'boundary'}
                  className={`tab-btn ${activeTab === 'boundary' ? 'active' : ''}`}
                  onClick={() => setActiveTab('boundary')}
                >
                  <EyeOff size={16} strokeWidth={1.5} />
                  <span>Boundary trace</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'ledger'}
                  className={`tab-btn ${activeTab === 'ledger' ? 'active' : ''}`}
                  onClick={() => setActiveTab('ledger')}
                >
                  <Lock size={16} strokeWidth={1.5} />
                  <span>Consent ledger</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'byok'}
                  className={`tab-btn ${activeTab === 'byok' ? 'active' : ''}`}
                  onClick={() => setActiveTab('byok')}
                >
                  <KeyRound size={16} strokeWidth={1.5} />
                  <span>BYOK & rules</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'manifest'}
                  className={`tab-btn ${activeTab === 'manifest' ? 'active' : ''}`}
                  onClick={() => setActiveTab('manifest')}
                >
                  <FileCode2 size={16} strokeWidth={1.5} />
                  <span>Manifest & HOCON</span>
                </button>
              </div>

              <div className="panel-subtitle mono">{auditMessage}</div>
            </div>

            {activeTab === 'boundary' && (
              <>
                <div className="notice-banner">
                  <div>
                    <strong>{currentScenario.peerName}</strong>{' '}
                    <span className="mono">({currentScenario.trustTier})</span> —{' '}
                    {currentScenario.notes}
                  </div>
                  <span
                    className={
                      scrubResult.leakCheckPassed ? 'tag positive' : 'tag negative'
                    }
                  >
                    {scrubResult.leakCheckPassed ? (
                      <CheckCircle2 size={14} strokeWidth={1.5} />
                    ) : (
                      <XCircle size={14} strokeWidth={1.5} />
                    )}
                    <span>
                      {scrubResult.leakCheckPassed
                        ? 'Leak check: 0 private fields'
                        : 'Leak check failed'}
                    </span>
                  </span>
                </div>

                <div className="action-bar">
                  <div className="action-group">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        handleInjectField('apiKey', 'demo_injected_api_handle_01')
                      }
                    >
                      <Plus size={14} strokeWidth={1.5} />
                      <span>Inject apiKey probe</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => handleInjectField('patientDob', '1990-08-21')}
                    >
                      <Plus size={14} strokeWidth={1.5} />
                      <span>Inject patientDob probe</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={handleResetPayload}
                    >
                      <RefreshCw size={14} strokeWidth={1.5} />
                      <span>Reset payload</span>
                    </button>
                  </div>

                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      setDirection((prev) =>
                        prev === 'caller_to_peer' ? 'peer_to_caller' : 'caller_to_peer',
                      )
                    }
                  >
                    <ArrowLeftRight size={14} strokeWidth={1.5} />
                    <span className="mono">{direction}</span>
                  </button>
                </div>

                <div className="split-editors">
                  <div className="code-card">
                    <div className="code-card-head">
                      <span className="stat-label">Inbound sly_data (caller origin)</span>
                      <span className="tag mono">{scrubResult.inputBytes} B</span>
                    </div>
                    <textarea
                      aria-label="Inbound sly_data JSON"
                      className="code-textarea"
                      value={inboundJson}
                      onChange={(e) => setInboundJson(e.target.value)}
                      spellCheck={false}
                    />
                    {parsedInbound.parseError && (
                      <div className="panel-subtitle" style={{ color: 'var(--negative)' }}>
                        {parsedInbound.parseError}
                      </div>
                    )}
                  </div>

                  <div className="code-card">
                    <div className="code-card-head">
                      <span className="stat-label">
                        Outbound serialized packet (peer origin)
                      </span>
                      <span className="tag accent mono">
                        {scrubResult.outputBytes} B
                      </span>
                    </div>
                    <pre className="code-pre" aria-label="Outbound serialized sly_data">
                      {scrubResult.serializedJson}
                    </pre>
                    <div className="panel-subtitle">
                      {effectiveConsentGranted
                        ? 'Only explicitly allow-listed non-sensitive fields are serialized'
                        : 'Cross-origin serialization halted by consent or circuit-breaker gate'}
                    </div>
                  </div>
                </div>

                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Field path</th>
                        <th>Output path</th>
                        <th>Class</th>
                        <th>Rule matched</th>
                        <th>Decision</th>
                        <th>Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scrubResult.traces.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="panel-subtitle">
                            No fields in inbound sly_data payload
                          </td>
                        </tr>
                      ) : (
                        scrubResult.traces.map((trace) => (
                          <tr key={`${trace.path}-${trace.decision}`}>
                            <td className="mono">{trace.path}</td>
                            <td className="mono">{trace.outputPath ?? '—'}</td>
                            <td>
                              <span className="tag">{trace.classification}</span>
                            </td>
                            <td className="mono">{trace.rulePattern ?? '—'}</td>
                            <td>
                              <span className={decisionTagClass(trace.decision)}>
                                {formatDecisionLabel(trace.decision)}
                              </span>
                            </td>
                            <td>{formatReasonLabel(trace.reason)}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </>
            )}

            {activeTab === 'ledger' && (
              <>
                <div
                  className={`notice-banner ${ledgerIntegrity.valid ? 'positive' : 'negative'}`}
                >
                  <div>
                    <strong>Hash-chain integrity:</strong> {ledgerIntegrity.reason}
                  </div>
                  <div className="action-group">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setTamperSimulated((prev) => !prev)}
                    >
                      <AlertTriangle size={14} strokeWidth={1.5} />
                      <span>
                        {tamperSimulated ? 'Restore valid chain' : 'Simulate tamper check'}
                      </span>
                    </button>
                  </div>
                </div>

                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Seq</th>
                        <th>Peer origin</th>
                        <th>Decision</th>
                        <th>Scopes</th>
                        <th>Entry hash</th>
                      </tr>
                    </thead>
                    <tbody>
                      {displayedLedger.map((entry) => (
                        <tr key={entry.id}>
                          <td className="mono">#{entry.seq}</td>
                          <td>
                            <div style={{ fontWeight: 500 }}>{entry.peerId}</div>
                            <div className="panel-subtitle mono">{entry.peerOrigin}</div>
                          </td>
                          <td>
                            <span
                              className={`tag ${
                                entry.decision === 'GRANT'
                                  ? 'positive'
                                  : entry.decision === 'DENY'
                                    ? 'negative'
                                    : 'warning'
                              }`}
                            >
                              {entry.decision}
                            </span>
                          </td>
                          <td className="mono">{entry.scopes.join(', ')}</td>
                          <td className="mono">{entry.entryHash}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}

            {activeTab === 'byok' && (
              <>
                <div className="notice-banner positive">
                  <div>
                    <strong>Visitor BYOK isolation active:</strong> Session{' '}
                    <span className="mono">{byokSession.sessionId}</span> uses handle{' '}
                    <span className="mono">{byokSession.syntheticHandle}</span> under{' '}
                    <span className="mono">{byokSession.retentionPolicy}</span> policy.
                    Transmit cross-origin is locked to <span className="mono">false</span>.
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setByokModalOpen(true)}
                  >
                    Configure BYOK
                  </button>
                </div>

                <div className="panel" style={{ padding: 16 }}>
                  <div className="panel-header">
                    <h3 className="panel-title">Allow-rule compiler</h3>
                    <span className="panel-subtitle">
                      Protected private keys stay blocked even if a wildcard rule exists
                    </span>
                  </div>

                  <div className="form-grid" style={{ marginBottom: 12 }}>
                    <div className="field">
                      <label htmlFor="rule-pattern">Field pattern or wildcard</label>
                      <input
                        id="rule-pattern"
                        className="input mono"
                        placeholder="e.g. sly_ctx_* or orderStatus"
                        value={newRulePattern}
                        onChange={(e) => setNewRulePattern(e.target.value)}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="rule-alias">Optional output alias</label>
                      <input
                        id="rule-alias"
                        className="input mono"
                        placeholder="e.g. tierCode"
                        value={newRuleAlias}
                        onChange={(e) => setNewRuleAlias(e.target.value)}
                      />
                    </div>
                  </div>

                  <div className="action-bar" style={{ marginBottom: 14 }}>
                    <div className="action-group">
                      <select
                        aria-label="Rule direction"
                        className="input"
                        value={newRuleDirection}
                        onChange={(e) =>
                          setNewRuleDirection(e.target.value as BoundaryDirection | 'both')
                        }
                      >
                        <option value="caller_to_peer">caller_to_peer</option>
                        <option value="peer_to_caller">peer_to_caller</option>
                        <option value="both">both</option>
                      </select>
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        onClick={handleAddAllowRule}
                      >
                        <Plus size={14} strokeWidth={1.5} />
                        <span>Add allow rule</span>
                      </button>
                    </div>
                  </div>

                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Pattern</th>
                          <th>Alias target</th>
                          <th>Direction</th>
                          <th>State</th>
                          <th>Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {allowRules.map((rule) => (
                          <tr key={rule.id}>
                            <td className="mono">{rule.pattern}</td>
                            <td className="mono">{rule.targetKey ?? '—'}</td>
                            <td className="mono">{rule.direction}</td>
                            <td>
                              <button
                                type="button"
                                className={`tag ${rule.enabled ? 'positive' : ''}`}
                                onClick={() => handleToggleRule(rule.id)}
                              >
                                {rule.enabled ? 'Enabled' : 'Disabled'}
                              </button>
                            </td>
                            <td>
                              <button
                                type="button"
                                className="btn btn-sm"
                                aria-label={`Delete rule ${rule.pattern}`}
                                onClick={() => handleDeleteRule(rule.id)}
                              >
                                <Trash2 size={14} strokeWidth={1.5} />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            )}

            {activeTab === 'manifest' && (
              <>
                <div className="split-editors">
                  <div className="code-card">
                    <div className="code-card-head">
                      <span className="stat-label">agent-manifest.json checks</span>
                      <span
                        className={manifestValidation.valid ? 'tag positive' : 'tag negative'}
                      >
                        {manifestValidation.valid ? 'Compliant' : 'Errors'}
                      </span>
                    </div>
                    <div className="control-list">
                      {manifestValidation.checks.map((c) => (
                        <div
                          key={c.id}
                          style={{
                            display: 'flex',
                            alignItems: 'flex-start',
                            justifyContent: 'space-between',
                            gap: 8,
                          }}
                        >
                          <div>
                            <div style={{ fontWeight: 500, fontSize: 13 }}>{c.label}</div>
                            <div className="panel-subtitle mono">{c.detail}</div>
                          </div>
                          <span className={c.passed ? 'tag positive' : 'tag negative'}>
                            {c.passed ? 'Pass' : 'Fail'}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="code-card">
                    <div className="code-card-head">
                      <span className="stat-label">policyvault.network.json checks</span>
                      <span
                        className={networkValidation.valid ? 'tag positive' : 'tag negative'}
                      >
                        {networkValidation.valid ? 'Compliant' : 'Errors'}
                      </span>
                    </div>
                    <div className="control-list">
                      {networkValidation.checks.map((c) => (
                        <div
                          key={c.id}
                          style={{
                            display: 'flex',
                            alignItems: 'flex-start',
                            justifyContent: 'space-between',
                            gap: 8,
                          }}
                        >
                          <div>
                            <div style={{ fontWeight: 500, fontSize: 13 }}>{c.label}</div>
                            <div className="panel-subtitle mono">{c.detail}</div>
                          </div>
                          <span className={c.passed ? 'tag positive' : 'tag negative'}>
                            {c.passed ? 'Pass' : 'Fail'}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="code-card">
                  <div className="code-card-head">
                    <span className="stat-label">Compiled Neuro-SAN HOCON specification</span>
                    <div className="action-group">
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={handleCopyHocon}
                      >
                        <Copy size={14} strokeWidth={1.5} />
                        <span>{copiedHocon ? 'Copied' : 'Copy HOCON'}</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          handleDownloadFile(
                            'policyvault.network.hocon',
                            compiledHocon,
                            'text/plain;charset=utf-8',
                          )
                        }
                      >
                        <Download size={14} strokeWidth={1.5} />
                        <span>Export .hocon</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          handleDownloadFile(
                            'policyvault.network.json',
                            JSON.stringify(syncedNetworkSpec, null, 2),
                            'application/json;charset=utf-8',
                          )
                        }
                      >
                        <Download size={14} strokeWidth={1.5} />
                        <span>Export .network.json</span>
                      </button>
                    </div>
                  </div>
                  <pre className="code-pre" style={{ maxHeight: 360 }}>
                    {compiledHocon}
                  </pre>
                </div>
              </>
            )}
          </div>
        </section>
      </main>

      {byokModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="byok-modal-title"
        >
          <div className="modal-card">
            <div className="panel-header" style={{ marginBottom: 0 }}>
              <h2 id="byok-modal-title" className="panel-title">
                <KeyRound size={16} strokeWidth={1.5} />
                <span>Visitor BYOK session router</span>
              </h2>
              <button
                type="button"
                className="btn btn-sm"
                aria-label="Close modal"
                onClick={() => setByokModalOpen(false)}
              >
                <X size={14} strokeWidth={1.5} />
              </button>
            </div>

            <div className="panel-subtitle">
              Open Agentic Web MVP Profile 0.3 keeps visitor-supplied model keys in local
              browser memory. Handles never serialize into cross-origin sly_data packets.
            </div>

            <div className="form-grid">
              <div className="field">
                <label htmlFor="byok-session-id">Session identifier</label>
                <input
                  id="byok-session-id"
                  className="input mono"
                  value={byokSession.sessionId}
                  onChange={(e) =>
                    setByokSession((prev) => ({ ...prev, sessionId: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor="byok-provider">Model provider</label>
                <select
                  id="byok-provider"
                  className="input"
                  value={byokSession.provider}
                  onChange={(e) =>
                    setByokSession((prev) => ({
                      ...prev,
                      provider: e.target.value as VisitorByokSession['provider'],
                    }))
                  }
                >
                  <option value="local_mock">local_mock</option>
                  <option value="openai">openai</option>
                  <option value="anthropic">anthropic</option>
                  <option value="gemini">gemini</option>
                </select>
              </div>

              <div className="field">
                <label htmlFor="byok-handle">Synthetic vault handle</label>
                <input
                  id="byok-handle"
                  className="input mono"
                  value={byokSession.syntheticHandle}
                  onChange={(e) =>
                    setByokSession((prev) => ({
                      ...prev,
                      syntheticHandle: e.target.value,
                    }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor="byok-retention">Retention policy</label>
                <select
                  id="byok-retention"
                  className="input"
                  value={byokSession.retentionPolicy}
                  onChange={(e) =>
                    setByokSession((prev) => ({
                      ...prev,
                      retentionPolicy: e.target.value as VisitorByokSession['retentionPolicy'],
                    }))
                  }
                >
                  <option value="memory_only">memory_only</option>
                  <option value="session_ephemeral">session_ephemeral</option>
                </select>
              </div>
            </div>

            <div className="notice-banner positive">
              <div>
                <strong>Cross-origin transmission:</strong> Locked to{' '}
                <span className="mono">false</span> for origin{' '}
                <span className="mono">{byokSession.boundOrigin}</span>
              </div>
            </div>

            <div className="action-bar">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  handleInjectField('visitorByokKey', byokSession.syntheticHandle);
                  setByokModalOpen(false);
                  setActiveTab('boundary');
                }}
              >
                Test BYOK scrub in trace
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => setByokModalOpen(false)}
              >
                Save local session
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
