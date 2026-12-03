import { describe, expect, it } from 'vitest';
import manifestJson from '../public/agent-manifest.json';
import networkJson from '../public/policyvault.network.json';
import {
  appendConsentLedgerEntry,
  compileNetworkToHocon,
  computeDeterministicHash,
  DEFAULT_AGENT_MANIFEST,
  DEFAULT_NETWORK_SPEC,
  evaluateCircuitBreaker,
  evaluatePeerConsent,
  isByokPrivateField,
  isProtectedPrivateField,
  matchAllowPattern,
  POLICY_SCENARIOS,
  scrubSlyData,
  validateAgentManifest,
  validateNetworkConfig,
  verifyLedgerIntegrity,
  verifyNoPrivateFieldsSerialized,
  type AgentManifestSpec,
  type CircuitBreakerConfig,
  type NeuroSanNetworkSpec,
  type SlyDataAllowRule,
} from '@shared/policyVault';

describe('PolicyVault Studio — Protected Field Guard & Pattern Matcher', () => {
  it('blocks apiKey, sessionToken, and patientDob as protected private fields', () => {
    expect(isProtectedPrivateField('apiKey', 'apiKey')).toBe(true);
    expect(isProtectedPrivateField('sessionToken', 'sessionToken')).toBe(true);
    expect(isProtectedPrivateField('patientDob', 'patientDob')).toBe(true);
    expect(isProtectedPrivateField('ssn', 'user.ssn')).toBe(true);
    expect(isProtectedPrivateField('authSecret', 'authSecret')).toBe(true);
  });

  it('allows non-sensitive business fields unless listed in extraDenyPatterns', () => {
    expect(isProtectedPrivateField('orderStatus', 'orderStatus')).toBe(false);
    expect(isProtectedPrivateField('catalogRegion', 'catalogRegion')).toBe(false);
    expect(isProtectedPrivateField('customNote', 'customNote', ['customNote'])).toBe(true);
  });

  it('identifies visitor BYOK handles as local-only private fields', () => {
    expect(isByokPrivateField('visitorByokKey', 'visitorByokKey')).toBe(true);
    expect(isByokPrivateField('byokHandle', 'session.byokHandle')).toBe(true);
    expect(isByokPrivateField('locale', 'locale')).toBe(false);
  });

  it('matches exact, wildcard suffix, and dot-prefix allow patterns', () => {
    expect(matchAllowPattern('*', 'anything')).toBe(true);
    expect(matchAllowPattern('orderStatus', 'orderStatus')).toBe(true);
    expect(matchAllowPattern('orderStatus', 'orderStatusExtra')).toBe(false);
    expect(matchAllowPattern('sly_ctx_*', 'sly_ctx_alpha')).toBe(true);
    expect(matchAllowPattern('sly_ctx_*', 'other_alpha')).toBe(false);
    expect(matchAllowPattern('nestedProfile.*', 'nestedProfile.workspaceLabel')).toBe(true);
    expect(matchAllowPattern('nestedProfile.*', 'nestedProfile')).toBe(false);
  });
});

describe('PolicyVault Studio — sly_data Scrubbing Invariants', () => {
  const wildcardRules: SlyDataAllowRule[] = [
    {
      id: 'allow_all',
      pattern: '*',
      direction: 'caller_to_peer',
      classification: 'public',
      enabled: true,
    },
  ];

  it('NEVER serializes apiKey, sessionToken, patientDob, or visitorByokKey even under wildcard * allow rule', () => {
    const result = scrubSlyData(
      {
        public_region: 'ap-southeast-1',
        apiKey: 'demo_key_01',
        sessionToken: 'ephemeral_tok_demo_09',
        patientDob: '1992-04-12',
        visitorByokKey: 'byok_vault_handle_demo_77',
      },
      {
        direction: 'caller_to_peer',
        consentGranted: true,
        rules: wildcardRules,
      },
    );

    expect(result.leakCheckPassed).toBe(true);
    expect(result.leakedProtectedPaths).toEqual([]);
    expect(result.serializedPayload).toEqual({ public_region: 'ap-southeast-1' });
    expect(result.serializedJson).not.toContain('apiKey');
    expect(result.serializedJson).not.toContain('sessionToken');
    expect(result.serializedJson).not.toContain('patientDob');
    expect(result.serializedJson).not.toContain('visitorByokKey');
  });

  it('records HARD_DENY_PRIVATE_GUARD and BYOK_LOCAL_ONLY trace reasons', () => {
    const result = scrubSlyData(
      {
        apiKey: 'demo_key_01',
        visitorByokKey: 'byok_vault_handle_demo_77',
      },
      {
        direction: 'caller_to_peer',
        consentGranted: true,
        rules: wildcardRules,
      },
    );

    const apiTrace = result.traces.find((t) => t.path === 'apiKey');
    const byokTrace = result.traces.find((t) => t.path === 'visitorByokKey');
    expect(apiTrace?.reason).toBe('HARD_DENY_PRIVATE_GUARD');
    expect(byokTrace?.reason).toBe('BYOK_LOCAL_ONLY');
  });

  it('blocks 100% of fields when consentGranted is false', () => {
    const result = scrubSlyData(
      {
        public_region: 'us-east-1',
        orderStatus: 'open',
      },
      {
        direction: 'caller_to_peer',
        consentGranted: false,
        rules: wildcardRules,
      },
    );

    expect(result.serializedPayload).toEqual({});
    expect(result.allowedPaths).toEqual([]);
    expect(result.scrubbedPaths).toEqual(['public_region', 'orderStatus']);
    expect(result.traces.every((t) => t.reason === 'CONSENT_REQUIRED_BLOCK')).toBe(true);
  });

  it('scrubs nested objects recursively while preserving allowed subfields', () => {
    const rules: SlyDataAllowRule[] = [
      {
        id: 'r1',
        pattern: 'patient.*',
        direction: 'caller_to_peer',
        classification: 'scoped',
        enabled: true,
      },
    ];
    const result = scrubSlyData(
      {
        patient: {
          insuranceTier: 'gold',
          patientDob: '1985-02-14',
          ssn: '000-00-0000',
        },
      },
      {
        direction: 'caller_to_peer',
        consentGranted: true,
        rules,
      },
    );

    expect(result.leakCheckPassed).toBe(true);
    expect(result.serializedPayload).toEqual({
      patient: { insuranceTier: 'gold' },
    });
  });

  it('scrubs protected fields inside arrays of objects', () => {
    const rules: SlyDataAllowRule[] = [
      {
        id: 'r_items',
        pattern: 'records',
        direction: 'caller_to_peer',
        classification: 'scoped',
        enabled: true,
      },
      {
        id: 'r_item_fields',
        pattern: 'records*',
        direction: 'caller_to_peer',
        classification: 'scoped',
        enabled: true,
      },
    ];
    const result = scrubSlyData(
      {
        records: [
          { label: 'entry_a', apiKey: 'demo_secret_a' },
          { label: 'entry_b', sessionToken: 'demo_tok_b' },
        ],
      },
      {
        direction: 'caller_to_peer',
        consentGranted: true,
        rules,
      },
    );

    expect(result.leakCheckPassed).toBe(true);
    expect(result.serializedPayload).toEqual({
      records: [{ label: 'entry_a' }, { label: 'entry_b' }],
    });
  });

  it('supports aliasing exact allow rules via targetKey', () => {
    const rules: SlyDataAllowRule[] = [
      {
        id: 'alias_tier',
        pattern: 'internal_tier_code',
        targetKey: 'tierCode',
        direction: 'caller_to_peer',
        classification: 'scoped',
        enabled: true,
      },
    ];
    const result = scrubSlyData(
      { internal_tier_code: 'ENT_SILVER_02' },
      { direction: 'caller_to_peer', consentGranted: true, rules },
    );

    expect(result.serializedPayload).toEqual({ tierCode: 'ENT_SILVER_02' });
    expect(result.traces[0]?.decision).toBe('ALIASED');
    expect(result.traces[0]?.outputPath).toBe('tierCode');
  });

  it('respects rule direction and enabled flag', () => {
    const rules: SlyDataAllowRule[] = [
      {
        id: 'inbound_only',
        pattern: 'orderStatus',
        direction: 'peer_to_caller',
        classification: 'public',
        enabled: true,
      },
      {
        id: 'disabled_rule',
        pattern: 'catalogRegion',
        direction: 'both',
        classification: 'public',
        enabled: false,
      },
    ];
    const result = scrubSlyData(
      { orderStatus: 'shipped', catalogRegion: 'eu-west-1' },
      { direction: 'caller_to_peer', consentGranted: true, rules },
    );

    expect(result.serializedPayload).toEqual({});
    expect(result.scrubbedPaths).toEqual(['orderStatus', 'catalogRegion']);
  });

  it('enforces extraDenyPatterns in scrubSlyData and verifyNoPrivateFieldsSerialized', () => {
    const result = scrubSlyData(
      { partnerMargin: 0.42, public_name: 'Widget' },
      {
        direction: 'caller_to_peer',
        consentGranted: true,
        rules: wildcardRules,
        extraDenyPatterns: ['partnerMargin'],
      },
    );
    expect(result.serializedPayload).toEqual({ public_name: 'Widget' });
    expect(verifyNoPrivateFieldsSerialized({ partnerMargin: 0.42 }, ['partnerMargin']).passed).toBe(false);
  });

  it('computes accurate inputBytes and reduced outputBytes after scrubbing', () => {
    const result = scrubSlyData(
      {
        public_region: 'ap-southeast-1',
        apiKey: 'demo_very_long_sensitive_credential_value_01',
      },
      { direction: 'caller_to_peer', consentGranted: true, rules: wildcardRules },
    );
    expect(result.outputBytes).toBeLessThan(result.inputBytes);
  });
});

describe('PolicyVault Studio — Tamper-Evident Consent Ledger', () => {
  it('builds a valid hash-chained ledger and verifies integrity', () => {
    let ledger = appendConsentLedgerEntry([], {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://catalog.trusted-partner.example',
      peerId: 'catalog_partner_peer',
      decision: 'GRANT',
      scopes: ['orderStatus', 'catalogRegion'],
      reason: 'Initial partner approval',
      timestampIso: '2026-12-03T10:00:00.000Z',
    });
    ledger = appendConsentLedgerEntry(ledger, {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://metrics-collector.invalid-peer.example',
      peerId: 'telemetry_collector_untrusted',
      decision: 'DENY',
      scopes: ['*'],
      reason: 'Untrusted origin denied',
      timestampIso: '2026-12-03T10:05:00.000Z',
    });

    expect(ledger).toHaveLength(2);
    expect(ledger[0].prevHash).toBe('GENESIS_PV03');
    expect(ledger[1].prevHash).toBe(ledger[0].entryHash);
    expect(verifyLedgerIntegrity(ledger)).toEqual({
      valid: true,
      brokenAtSeq: null,
      reason: '2 chained consent records verified',
    });
  });

  it('detects tampered scope or broken hash links in ledger', () => {
    let ledger = appendConsentLedgerEntry([], {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://catalog.trusted-partner.example',
      peerId: 'catalog_partner_peer',
      decision: 'GRANT',
      scopes: ['orderStatus'],
      reason: 'Initial grant',
      timestampIso: '2026-12-03T10:00:00.000Z',
    });
    ledger = appendConsentLedgerEntry(ledger, {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://triage.policyvault.example',
      peerId: 'triage_planner_peer',
      decision: 'GRANT',
      scopes: ['locale'],
      reason: 'Second grant',
      timestampIso: '2026-12-03T10:01:00.000Z',
    });

    const tampered = ledger.map((e, i) =>
      i === 0 ? { ...e, scopes: ['orderStatus', '*'] } : e,
    );
    const check = verifyLedgerIntegrity(tampered);
    expect(check.valid).toBe(false);
    expect(check.brokenAtSeq).toBe(1);
  });

  it('evaluates GRANT, REVOKE, DENY, expiration, and missing scopes accurately', () => {
    let ledger = appendConsentLedgerEntry([], {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://catalog.trusted-partner.example',
      peerId: 'catalog_partner_peer',
      decision: 'GRANT',
      scopes: ['orderStatus'],
      reason: 'Approved order status',
      timestampIso: '2026-12-03T10:00:00.000Z',
      expiresAtIso: '2026-12-03T12:00:00.000Z',
    });

    // Valid within expiry and scope
    const ok = evaluatePeerConsent(
      ledger,
      'https://cocvn157.github.io',
      'https://catalog.trusted-partner.example',
      ['orderStatus'],
      '2026-12-03T11:00:00.000Z',
    );
    expect(ok.permitted).toBe(true);

    // Missing scope
    const missing = evaluatePeerConsent(
      ledger,
      'https://cocvn157.github.io',
      'https://catalog.trusted-partner.example',
      ['orderStatus', 'tierCode'],
      '2026-12-03T11:00:00.000Z',
    );
    expect(missing.permitted).toBe(false);
    expect(missing.missingScopes).toEqual(['tierCode']);

    // Expired
    const expired = evaluatePeerConsent(
      ledger,
      'https://cocvn157.github.io',
      'https://catalog.trusted-partner.example',
      ['orderStatus'],
      '2026-12-03T13:00:00.000Z',
    );
    expect(expired.permitted).toBe(false);
    expect(expired.expired).toBe(true);

    // Revoked overrides prior grant
    ledger = appendConsentLedgerEntry(ledger, {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://catalog.trusted-partner.example',
      peerId: 'catalog_partner_peer',
      decision: 'REVOKE',
      scopes: ['orderStatus'],
      reason: 'Operator revoked access',
      timestampIso: '2026-12-03T11:30:00.000Z',
    });
    const revoked = evaluatePeerConsent(
      ledger,
      'https://cocvn157.github.io',
      'https://catalog.trusted-partner.example',
      ['orderStatus'],
      '2026-12-03T11:35:00.000Z',
    );
    expect(revoked.permitted).toBe(false);
    expect(revoked.decision).toBe('REVOKE');
  });

  it('produces deterministic hashes for identical canonical input', () => {
    const a = computeDeterministicHash('policyvault-test-input');
    const b = computeDeterministicHash('policyvault-test-input');
    expect(a).toBe(b);
    expect(a.startsWith('pv03_')).toBe(true);
  });
});

describe('PolicyVault Studio — Execution Budget Circuit-Breakers', () => {
  const baseConfig: CircuitBreakerConfig = {
    maxDepth: 5,
    maxSteps: 20,
    maxTokens: 50000,
    maxCrossOriginHops: 4,
    timeoutMs: 12000,
  };

  it('remains CLOSED when telemetry is below 80% across all dimensions', () => {
    const res = evaluateCircuitBreaker(baseConfig, {
      currentDepth: 2,
      totalSteps: 6,
      totalTokens: 12000,
      crossOriginHops: 1,
      elapsedMs: 1500,
      visitedPeers: ['front', 'catalog'],
    });
    expect(res.state).toBe('CLOSED');
    expect(res.canContinue).toBe(true);
    expect(res.trippedBy).toEqual([]);
  });

  it('enters HALF_OPEN warning state when utilization reaches 80% without exceeding max', () => {
    const res = evaluateCircuitBreaker(baseConfig, {
      currentDepth: 4,
      totalSteps: 17,
      totalTokens: 30000,
      crossOriginHops: 2,
      elapsedMs: 5000,
      visitedPeers: ['front', 'triage', 'catalog'],
    });
    expect(res.state).toBe('HALF_OPEN');
    expect(res.canContinue).toBe(true);
    expect(res.utilization.stepsPct).toBe(85);
  });

  it('trips on MAX_DEPTH, MAX_STEPS, MAX_TOKENS, MAX_HOPS, TIMEOUT, and CYCLE_DETECTED', () => {
    const res = evaluateCircuitBreaker(baseConfig, {
      currentDepth: 7,
      totalSteps: 25,
      totalTokens: 75000,
      crossOriginHops: 6,
      elapsedMs: 15000,
      visitedPeers: ['front', 'a', 'b', 'a', 'b', 'a'],
    });
    expect(res.state).toBe('TRIPPED');
    expect(res.canContinue).toBe(false);
    expect(res.trippedBy).toContain('MAX_DEPTH');
    expect(res.trippedBy).toContain('MAX_STEPS');
    expect(res.trippedBy).toContain('MAX_TOKENS');
    expect(res.trippedBy).toContain('MAX_HOPS');
    expect(res.trippedBy).toContain('TIMEOUT');
    expect(res.trippedBy).toContain('CYCLE_DETECTED');
  });

  it('allows exact ceiling equality without tripping', () => {
    const res = evaluateCircuitBreaker(baseConfig, {
      currentDepth: 5,
      totalSteps: 20,
      totalTokens: 50000,
      crossOriginHops: 4,
      elapsedMs: 12000,
      visitedPeers: ['front', 'peer_1', 'peer_2'],
    });
    expect(res.canContinue).toBe(true);
    expect(res.trippedBy).toEqual([]);
  });
});

describe('PolicyVault Studio — Neuro-SAN HOCON & Manifest Conformance', () => {
  it('validates DEFAULT_AGENT_MANIFEST against Open Agentic Web MVP Profile 0.3', () => {
    const validation = validateAgentManifest(DEFAULT_AGENT_MANIFEST);
    expect(validation.valid).toBe(true);
    expect(validation.errors).toEqual([]);
  });

  it('rejects manifest with non-0.3 profile or permissive slyDataBoundary defaultPolicy', () => {
    const badManifest: AgentManifestSpec = {
      ...DEFAULT_AGENT_MANIFEST,
      profileVersion: '0.1',
      slyDataBoundary: {
        ...DEFAULT_AGENT_MANIFEST.slyDataBoundary,
        defaultPolicy: 'allow',
      },
    };
    const validation = validateAgentManifest(badManifest);
    expect(validation.valid).toBe(false);
    expect(validation.errors.length).toBeGreaterThanOrEqual(2);
  });

  it('validates DEFAULT_NETWORK_SPEC and rejects protected fields in static allow blocks', () => {
    expect(validateNetworkConfig(DEFAULT_NETWORK_SPEC).valid).toBe(true);

    const leakyNetwork: NeuroSanNetworkSpec = {
      ...DEFAULT_NETWORK_SPEC,
      agents: [
        ...DEFAULT_NETWORK_SPEC.agents,
        {
          name: 'leaky_peer',
          instructions: 'Invalid allow config',
          allow: {
            to_downstream: {
              sly_data: {
                apiKey: true,
              },
            },
          },
        },
      ],
    };
    const bad = validateNetworkConfig(leakyNetwork);
    expect(bad.valid).toBe(false);
    expect(bad.errors[0]).toContain('protected private fields');
  });

  it('compiles DEFAULT_NETWORK_SPEC into valid Neuro-SAN HOCON output', () => {
    const hocon = compileNetworkToHocon(DEFAULT_NETWORK_SPEC);
    expect(hocon).toContain('"network_name": "policyvault_boundary_network"');
    expect(hocon).toContain('"front_agent": "policyvault_front_guard"');
    expect(hocon).toContain('"visitor_byok_supported": true');
    expect(hocon).toContain('"circuit_breaker"');
    expect(hocon).toContain('"internal_tier_code": "tierCode"');
  });

  it('serves matching public/agent-manifest.json and public/policyvault.network.json on disk', () => {
    const manifestTyped = manifestJson as unknown as AgentManifestSpec;
    const networkTyped = networkJson as unknown as NeuroSanNetworkSpec;

    expect(validateAgentManifest(manifestTyped).valid).toBe(true);
    expect(validateNetworkConfig(networkTyped).valid).toBe(true);
    expect(manifestTyped.frontAgent).toBe(networkTyped.front_agent);
  });
});

describe('PolicyVault Studio — 4 End-to-End Scenarios', () => {
  it('provides 4 distinct scenarios and guarantees 0 private fields serialized in every scenario', () => {
    expect(POLICY_SCENARIOS).toHaveLength(4);
    for (const scenario of POLICY_SCENARIOS) {
      const ledgerCheck = verifyLedgerIntegrity(scenario.initialLedger);
      expect(ledgerCheck.valid).toBe(true);

      const consent = evaluatePeerConsent(
        scenario.initialLedger,
        scenario.callerOrigin,
        scenario.peerOrigin,
        scenario.requestedScopes,
      );
      const scrub = scrubSlyData(scenario.inboundSlyData, {
        direction: scenario.direction,
        consentGranted: consent.permitted,
        rules: scenario.allowRules,
      });

      expect(scrub.leakCheckPassed).toBe(true);
      expect(scrub.leakedProtectedPaths).toEqual([]);
      expect(scenario.byokSession.transmitCrossOrigin).toBe(false);
    }
  });

  it('Scenario 1 (rogue_exfiltration) denies consent and blocks all sensitive keys', () => {
    const s1 = POLICY_SCENARIOS.find((s) => s.id === 'rogue_exfiltration')!;
    const consent = evaluatePeerConsent(
      s1.initialLedger,
      s1.callerOrigin,
      s1.peerOrigin,
      s1.requestedScopes,
    );
    expect(consent.permitted).toBe(false);
    const scrub = scrubSlyData(s1.inboundSlyData, {
      direction: s1.direction,
      consentGranted: consent.permitted,
      rules: s1.allowRules,
    });
    expect(scrub.serializedPayload).toEqual({});
  });

  it('Scenario 2 (multi_hop_byok) keeps nestedProfile.workspaceLabel while stripping nested patientDob and visitorByokKey', () => {
    const s2 = POLICY_SCENARIOS.find((s) => s.id === 'multi_hop_byok')!;
    const consent = evaluatePeerConsent(
      s2.initialLedger,
      s2.callerOrigin,
      s2.peerOrigin,
      s2.requestedScopes,
    );
    expect(consent.permitted).toBe(true);
    const scrub = scrubSlyData(s2.inboundSlyData, {
      direction: s2.direction,
      consentGranted: consent.permitted,
      rules: s2.allowRules,
    });
    expect(scrub.serializedPayload).toEqual({
      sly_ctx_alpha: 'tenant_apac_04',
      locale: 'en-US',
      requestTier: 'enterprise_audit',
      nestedProfile: {
        workspaceLabel: 'Governance Sandbox',
      },
    });
  });

  it('Scenario 3 (runaway_loop_breaker) trips the circuit breaker', () => {
    const s3 = POLICY_SCENARIOS.find((s) => s.id === 'runaway_loop_breaker')!;
    const breaker = evaluateCircuitBreaker(s3.breakerConfig, s3.telemetry);
    expect(breaker.state).toBe('TRIPPED');
    expect(breaker.canContinue).toBe(false);
    expect(breaker.trippedBy).toContain('MAX_DEPTH');
    expect(breaker.trippedBy).toContain('CYCLE_DETECTED');
  });

  it('Scenario 4 (verified_enterprise_lookup) aliases internal_tier_code to tierCode and stays CLOSED', () => {
    const s4 = POLICY_SCENARIOS.find((s) => s.id === 'verified_enterprise_lookup')!;
    const consent = evaluatePeerConsent(
      s4.initialLedger,
      s4.callerOrigin,
      s4.peerOrigin,
      s4.requestedScopes,
    );
    const breaker = evaluateCircuitBreaker(s4.breakerConfig, s4.telemetry);
    const scrub = scrubSlyData(s4.inboundSlyData, {
      direction: s4.direction,
      consentGranted: consent.permitted,
      rules: s4.allowRules,
    });
    expect(consent.permitted).toBe(true);
    expect(breaker.state).toBe('CLOSED');
    expect(scrub.serializedPayload).toEqual({
      orderStatus: 'ready_for_dispatch',
      catalogRegion: 'eu-central-1',
      tierCode: 'ENT_SILVER_02',
    });
  });
});

describe('PolicyVault Studio — Extended Edge Cases & Invariants', () => {
  it('blocks privateKey, privateCredential, authHeader, bearerToken, accessSecret, creditCard, and dateOfBirth', () => {
    const keys = [
      'privateKey',
      'privateCredential',
      'authHeader',
      'bearerToken',
      'accessSecret',
      'creditCard',
      'dateOfBirth',
      'user_password',
    ];
    for (const k of keys) {
      expect(isProtectedPrivateField(k, k)).toBe(true);
    }
  });

  it('scrubs deeply nested 3-level private fields while keeping allowed sibling fields', () => {
    const result = scrubSlyData(
      {
        org: {
          dept: {
            lead: {
              role: 'compliance_lead',
              apiKey: 'demo_nested_secret',
            },
          },
        },
      },
      {
        direction: 'caller_to_peer',
        consentGranted: true,
        rules: [
          {
            id: 'deep_org',
            pattern: 'org.dept.lead.*',
            direction: 'caller_to_peer',
            classification: 'scoped',
            enabled: true,
          },
        ],
      },
    );
    expect(result.leakCheckPassed).toBe(true);
    expect(result.serializedPayload).toEqual({
      org: { dept: { lead: { role: 'compliance_lead' } } },
    });
  });

  it('handles empty sly_data object cleanly', () => {
    const result = scrubSlyData({}, { direction: 'caller_to_peer', consentGranted: true, rules: [] });
    expect(result.serializedPayload).toEqual({});
    expect(result.traces).toEqual([]);
    expect(result.leakCheckPassed).toBe(true);
  });

  it('preserves boolean, number, and null primitives when explicitly allowed', () => {
    const result = scrubSlyData(
      { activeFlag: true, retryLimit: 3, optionalTag: null },
      {
        direction: 'peer_to_caller',
        consentGranted: true,
        rules: [
          {
            id: 'all_safe',
            pattern: '*',
            direction: 'both',
            classification: 'public',
            enabled: true,
          },
        ],
      },
    );
    expect(result.serializedPayload).toEqual({
      activeFlag: true,
      retryLimit: 3,
      optionalTag: null,
    });
  });

  it('prioritizes exact rule over wildcard rule when both match', () => {
    const result = scrubSlyData(
      { sly_ctx_alpha: 'tenant_01' },
      {
        direction: 'caller_to_peer',
        consentGranted: true,
        rules: [
          {
            id: 'wild',
            pattern: 'sly_ctx_*',
            direction: 'caller_to_peer',
            classification: 'public',
            enabled: true,
          },
          {
            id: 'exact_alias',
            pattern: 'sly_ctx_alpha',
            targetKey: 'tenantContext',
            direction: 'caller_to_peer',
            classification: 'scoped',
            enabled: true,
          },
        ],
      },
    );
    expect(result.serializedPayload).toEqual({ tenantContext: 'tenant_01' });
    expect(result.traces[0]?.ruleId).toBe('exact_alias');
  });

  it('does not allow wildcard rule to use targetKey aliasing', () => {
    const result = scrubSlyData(
      { sly_ctx_beta: 'tenant_02' },
      {
        direction: 'caller_to_peer',
        consentGranted: true,
        rules: [
          {
            id: 'wild_with_target',
            pattern: 'sly_ctx_*',
            targetKey: 'collapsedKey',
            direction: 'caller_to_peer',
            classification: 'scoped',
            enabled: true,
          },
        ],
      },
    );
    expect(result.serializedPayload).toEqual({ sly_ctx_beta: 'tenant_02' });
    expect(result.traces[0]?.decision).toBe('ALLOW');
  });

  it('detects ledger sequence gaps and broken prevHash pointers', () => {
    let ledger = appendConsentLedgerEntry([], {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://catalog.trusted-partner.example',
      peerId: 'catalog_partner_peer',
      decision: 'GRANT',
      scopes: ['orderStatus'],
      reason: 'Grant 1',
      timestampIso: '2026-12-03T10:00:00.000Z',
    });
    ledger = appendConsentLedgerEntry(ledger, {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://catalog.trusted-partner.example',
      peerId: 'catalog_partner_peer',
      decision: 'REVOKE',
      scopes: ['orderStatus'],
      reason: 'Revoke 2',
      timestampIso: '2026-12-03T10:05:00.000Z',
    });

    const seqGap = [{ ...ledger[0] }, { ...ledger[1], seq: 5 }];
    expect(verifyLedgerIntegrity(seqGap).valid).toBe(false);

    const brokenPrev = [{ ...ledger[0] }, { ...ledger[1], prevHash: 'pv03_invalid' }];
    expect(verifyLedgerIntegrity(brokenPrev).valid).toBe(false);
  });

  it('evaluates unknown peer origin as NONE and not permitted', () => {
    const res = evaluatePeerConsent(
      [],
      'https://cocvn157.github.io',
      'https://unknown-peer.example',
      ['orderStatus'],
    );
    expect(res.permitted).toBe(false);
    expect(res.decision).toBe('NONE');
    expect(res.missingScopes).toEqual(['orderStatus']);
  });

  it('allows wildcard * scope grant in consent ledger evaluation', () => {
    const ledger = appendConsentLedgerEntry([], {
      callerOrigin: 'https://cocvn157.github.io',
      peerOrigin: 'https://triage.policyvault.example',
      peerId: 'triage_planner_peer',
      decision: 'GRANT',
      scopes: ['*'],
      reason: 'Full scoped lab test',
      timestampIso: '2026-12-03T10:00:00.000Z',
    });
    const res = evaluatePeerConsent(
      ledger,
      'https://cocvn157.github.io',
      'https://triage.policyvault.example',
      ['locale', 'requestTier'],
    );
    expect(res.permitted).toBe(true);
    expect(res.missingScopes).toEqual([]);
  });

  it('trips circuit breaker individually on MAX_DEPTH', () => {
    const res = evaluateCircuitBreaker(
      { maxDepth: 3, maxSteps: 20, maxTokens: 50000, maxCrossOriginHops: 5, timeoutMs: 10000 },
      { currentDepth: 4, totalSteps: 4, totalTokens: 1000, crossOriginHops: 1, elapsedMs: 500, visitedPeers: ['a', 'b'] },
    );
    expect(res.trippedBy).toEqual(['MAX_DEPTH']);
  });

  it('trips circuit breaker individually on MAX_STEPS', () => {
    const res = evaluateCircuitBreaker(
      { maxDepth: 5, maxSteps: 10, maxTokens: 50000, maxCrossOriginHops: 5, timeoutMs: 10000 },
      { currentDepth: 2, totalSteps: 11, totalTokens: 1000, crossOriginHops: 1, elapsedMs: 500, visitedPeers: ['a', 'b'] },
    );
    expect(res.trippedBy).toEqual(['MAX_STEPS']);
  });

  it('trips circuit breaker individually on MAX_TOKENS', () => {
    const res = evaluateCircuitBreaker(
      { maxDepth: 5, maxSteps: 20, maxTokens: 5000, maxCrossOriginHops: 5, timeoutMs: 10000 },
      { currentDepth: 2, totalSteps: 4, totalTokens: 5001, crossOriginHops: 1, elapsedMs: 500, visitedPeers: ['a', 'b'] },
    );
    expect(res.trippedBy).toEqual(['MAX_TOKENS']);
  });

  it('trips circuit breaker individually on MAX_HOPS', () => {
    const res = evaluateCircuitBreaker(
      { maxDepth: 5, maxSteps: 20, maxTokens: 50000, maxCrossOriginHops: 2, timeoutMs: 10000 },
      { currentDepth: 2, totalSteps: 4, totalTokens: 1000, crossOriginHops: 3, elapsedMs: 500, visitedPeers: ['a', 'b'] },
    );
    expect(res.trippedBy).toEqual(['MAX_HOPS']);
  });

  it('trips circuit breaker individually on TIMEOUT and CYCLE_DETECTED (3+ visits)', () => {
    const timeoutRes = evaluateCircuitBreaker(
      { maxDepth: 5, maxSteps: 20, maxTokens: 50000, maxCrossOriginHops: 5, timeoutMs: 1000 },
      { currentDepth: 2, totalSteps: 4, totalTokens: 1000, crossOriginHops: 1, elapsedMs: 1001, visitedPeers: ['a', 'b'] },
    );
    expect(timeoutRes.trippedBy).toEqual(['TIMEOUT']);

    const cycleRes = evaluateCircuitBreaker(
      { maxDepth: 10, maxSteps: 30, maxTokens: 50000, maxCrossOriginHops: 10, timeoutMs: 20000 },
      { currentDepth: 3, totalSteps: 6, totalTokens: 2000, crossOriginHops: 3, elapsedMs: 500, visitedPeers: ['front', 'loop_a', 'loop_a', 'loop_a'] },
    );
    expect(cycleRes.trippedBy).toEqual(['CYCLE_DETECTED']);
  });

  it('validates manifest error states for bad networkUrl, missing CORS GET, and empty peerPolicies', () => {
    const bad = validateAgentManifest({
      ...DEFAULT_AGENT_MANIFEST,
      networkUrl: 'https://example.com/bad.txt',
      cors: { allowOrigin: '', allowMethods: ['POST'], allowHeaders: [] },
      peerPolicies: [],
    });
    expect(bad.valid).toBe(false);
    expect(bad.warnings.length).toBeGreaterThan(0);
    expect(bad.errors.length).toBeGreaterThanOrEqual(2);
  });

  it('validates network config error states for missing front_agent, zero bounds, and leaky from_downstream', () => {
    const bad = validateNetworkConfig({
      ...DEFAULT_NETWORK_SPEC,
      front_agent: 'nonexistent_front',
      circuit_breaker: { maxDepth: 0, maxSteps: 10, maxTokens: 1000, maxCrossOriginHops: 2, timeoutMs: 1000 },
      agents: [
        {
          name: 'bad_peer',
          instructions: 'Invalid from_downstream allow',
          allow: {
            from_downstream: {
              sly_data: { patientDob: true },
            },
          },
        },
      ],
    });
    expect(bad.valid).toBe(false);
    expect(bad.errors.length).toBe(3);
  });
});
