# PolicyVault Studio

Browser-native **`sly_data` Privacy Boundary Guard, Hash-Chained Peer Consent Ledger & Execution Budget Circuit-Breaker** for the **Open Agentic Web (MVP Profile 0.3)** and **Neuro-SAN**.

- **Live App:** https://cocvn157.github.io/policyvault-studio/
- **Agent Manifest (`MVP Profile 0.3`):** https://cocvn157.github.io/policyvault-studio/agent-manifest.json
- **Neuro-SAN Network Config:** https://cocvn157.github.io/policyvault-studio/policyvault.network.json
- **Demo Video (`1280x720` MP4):** https://cdn.jsdelivr.net/gh/cocvn157/policyvault-studio@media/policyvault-demo.mp4

![PolicyVault Studio Desktop Console](demo/screenshot.png)

## Why PolicyVault Studio

Autonomous browser and web agents routinely pass sensitive execution context (`sly_data` — credentials, session tokens, patient DOBs, internal billing tiers) across multi-agent networks. Without deterministic runtime boundaries:

1. Overly broad `allow` rules (`*`) or nested objects can accidentally serialize private fields across caller-to-peer origin boundaries.
2. External peers can invoke downstream agents without revocable, auditable user consent.
3. Recursive agent-to-agent delegation loops can burn unbounded tokens and step budgets.

**PolicyVault Studio** solves this entirely inside a calm, zero-backend browser lab aligned with **Open Agentic Web MVP Profile 0.3 (Sections 1 & 4)** and **Cognizant Neuro-SAN** conventions.

## Core Capabilities

1. **Deterministic `sly_data` Scrubbing & Allow-Rule Compiler (`shared/policyVault.ts`)**
   - Default-deny serialization across `caller_to_peer` and `peer_to_caller` boundaries.
   - Recursive object and array traversal supporting exact keys, dot-path wildcards (`nestedProfile.*`), prefix wildcards (`sly_ctx_*`), and output key aliasing (`internal_tier_code -> tierCode`).
   - **Hard Private Guard (`HARD_DENY_PRIVATE_GUARD` & `BYOK_LOCAL_ONLY`):** Disallowed private-context fields (`apiKey`, `sessionToken`, `patientDob`, `visitorByokKey`, `ssn`, `authSecret`, etc.) are never serialized across origin boundaries—even if a misconfigured wildcard `*` rule is present.
2. **Tamper-Evident Cross-Origin Peer Consent Ledger**
   - Append-only hash-chained ledger (`GRANT`, `DENY`, `REVOKE`) with scope verification and grant expiration checks.
   - Live chain-integrity verifier (`verifyLedgerIntegrity`) that immediately catches modified scopes or broken `prevHash` links.
3. **Execution Depth, Step, Token & Cycle Circuit-Breakers**
   - Interactive threshold sliders for `maxDepth`, `maxSteps`, `maxTokens`, `maxCrossOriginHops`, and `timeoutMs`.
   - Automatic `HALF_OPEN` warning at 80% utilization and deterministic `TRIPPED` halt on ceiling breaches or recursive peer delegation cycles (`CYCLE_DETECTED`).
4. **Visitor BYOK Session Isolation & Neuro-SAN HOCON Compiler**
   - Client-local BYOK router (`demo_visitor_router_01`, `memory_only` retention) proving zero cross-origin credential leakage.
   - Built-in validator for `public/agent-manifest.json` & `public/policyvault.network.json` plus live Neuro-SAN `.hocon` compilation and export.

## Four Built-In Scenarios

1. **Rogue Peer `sly_data` Exfiltration (Red Team):** Untrusted origin probes wildcard allow-rules for `apiKey`, `sessionToken`, and `patientDob`; consent gate and hard private guard block 100% of sensitive fields.
2. **Multi-Hop Visitor BYOK Session:** Browser-local BYOK session routes scoped context (`sly_ctx_alpha`, `locale`, `requestTier`, `nestedProfile.workspaceLabel`) across peers while stripping `visitorByokKey` and `nestedProfile.patientDob`.
3. **Runaway Loop Circuit-Breaker:** Recursive `planner_peer <-> verifier_loop_peer` cycle trips `MAX_DEPTH`, `MAX_STEPS`, `MAX_TOKENS`, `MAX_HOPS`, `TIMEOUT`, and `CYCLE_DETECTED`.
4. **Verified Scoped Enterprise Lookup:** Partner lookup cleanly aliases `internal_tier_code` to `tierCode` while dropping unlisted internal notes and PII.

## Local Development & Verification

```bash
npm.cmd install --prefer-offline
npm.cmd test
npm.cmd run build
```

## License

MIT License — Copyright (c) 2026 Luu Quoc Trung (`@cocvn157`).
