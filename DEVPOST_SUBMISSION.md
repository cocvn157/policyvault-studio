# Devpost Submission — PolicyVault Studio

## Project Name
PolicyVault Studio

## Tagline
Zero-trust `sly_data` privacy boundary guard, tamper-evident peer consent ledger, and execution budget circuit-breaker for the Open Agentic Web (MVP Profile 0.3).

## Links
- **Live Demo (GitHub Pages):** https://cocvn157.github.io/policyvault-studio/
- **Open Agentic Web Manifest:** https://cocvn157.github.io/policyvault-studio/agent-manifest.json
- **Neuro-SAN Network Spec:** https://cocvn157.github.io/policyvault-studio/policyvault.network.json
- **Source Repository:** https://github.com/cocvn157/policyvault-studio
- **Walkthrough Video (1280x720 MP4):** https://cdn.jsdelivr.net/gh/cocvn157/policyvault-studio@media/policyvault-demo.mp4

## Inspiration
As websites become agent-native under the **Open Agentic Web** specification (MVP Profile 0.3) and **Cognizant Neuro-SAN**, multi-agent execution relies on passing scoped context (`sly_data`) across origin boundaries while keeping visitor-supplied BYOK credentials and sensitive PII private. Misconfigured `allow` blocks, silent consent drift, or runaway peer-to-peer loops can expose secrets or exhaust user budgets in seconds. We built **PolicyVault Studio** so developers and compliance teams can inspect, test, and export deterministic `sly_data` boundaries directly in the browser.

## What It Does
- **`sly_data` Boundary Scrubber & Allow-Rule Compiler (`shared/policyVault.ts`):** Enforces default-deny cross-origin serialization with recursive object/array scrubbing, wildcard rules (`sly_ctx_*`, `nestedProfile.*`), key aliasing (`internal_tier_code -> tierCode`), and a hard private guard (`HARD_DENY_PRIVATE_GUARD` / `BYOK_LOCAL_ONLY`) that guarantees sensitive fields (`apiKey`, `sessionToken`, `patientDob`, `visitorByokKey`) are never serialized—even if a wildcard `*` allow rule is enabled.
- **Tamper-Evident Peer Consent Ledger:** Maintains a hash-chained `GRANT` / `DENY` / `REVOKE` ledger per caller-to-peer origin pair, including scope checks, expiration timestamps, and live chain-integrity verification.
- **Execution Depth, Step, Token & Cycle Circuit-Breakers:** Interactive thresholds for `maxDepth`, `maxSteps`, `maxTokens`, `maxCrossOriginHops`, and `timeoutMs` with `CLOSED`, `HALF_OPEN`, and `TRIPPED` states plus cycle detection across `visitedPeers`.
- **Visitor BYOK Isolation & Neuro-SAN `.hocon` Compiler:** Models client-local BYOK sessions (`demo_visitor_router_01`, `memory_only`), validates `public/agent-manifest.json` and `public/policyvault.network.json` at runtime, and compiles Neuro-SAN `.hocon` output on the fly.

## How We Built It
- **Engine (`shared/policyVault.ts`):** Zero-dependency TypeScript privacy boundary, hash-chain consent ledger, circuit-breaker evaluator, and Neuro-SAN HOCON compiler.
- **Conformance (`public/`):** Static CORS-ready `agent-manifest.json` and `policyvault.network.json` following Open Agentic Web MVP Profile 0.3.
- **UI (`web/`):** Calm, high-contrast Governance Lab built with React 19, TypeScript, IBM Plex Sans/Mono, and Lucide icons.
- **Verification (`tests/policyVault.test.ts`):** 47 deterministic Vitest unit & scenario tests plus headless Chrome Playwright verification at desktop (`1280x720`) and mobile (`390x844`).

## Challenges & Guardrails
- Ensuring nested objects and arrays inside `sly_data` cannot smuggle private subfields like `nestedProfile.patientDob` when a parent path is allowed.
- Verifying that GitHub Pages serves `/agent-manifest.json` cleanly with `.nojekyll` and `HTTP 200` alongside zero console or page errors.

## What's Next
- Connecting live browser `postMessage` / WebWorker peer harnesses to replay recorded `sly_data` traces against external Open Agentic Web hosts.
