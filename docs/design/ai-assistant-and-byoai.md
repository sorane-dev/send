# Built-in AI Assistant, Tiered BYOAI, and GitHub App Integration

**English** · [日本語](ai-assistant-and-byoai-ja.md)

> **Status**: Draft
> **Related**: [Agent Delegation & MCP (Profile E)](agent-delegation-and-mcp.md) · [DID Name Resolution](did-name-resolution.md) · [DID Management & Social Graph](did-management-and-social-graph.md)

This document summarizes the architecture for integrating an in-app AI assistant between Sorane Send's **Chat** and **Wallet** modes, combining zero-login on-device AI with opt-in Bring Your Own AI (BYOAI). See the [Japanese specification](ai-assistant-and-byoai-ja.md) for full details, diagrams, and context-disclosure tables.

## Core principles

1. **Local-first & zero-login baseline**: Users can ask how-to questions and get local guidance without creating an external account or sending data to a cloud LLM.
2. **Avoid static bearer tokens**: Prefer short-lived, refreshable tokens over pasted long-lived API keys. Start cloud BYOAI with a **GitHub App (Expiring User Tokens)** stored in Passkey PRF / OS Keychain/Keystore rather than plain browser storage.
3. **Decouple inference from public identity**: Connecting GitHub for BYOAI remains strictly private and unlinked from the user's `did:jwk`. Public `github:<login>` (`idp_verified`) alias binding is an explicit, separate action inside Wallet.
4. **Explicit local vs. cloud data boundaries**: Raw secrets, Passkey PRF keys, portraits, and physical ID payloads are never passed to any model. Sending selected Chat messages or Wallet metadata to a cloud provider requires explicit user confirmation.
5. **Read-only proposals + HITL**: Align the built-in assistant with Profile E — AI may summarize and draft, while state-changing actions (sending, OID4VP presentation, delegation approval) always require explicit human confirmation and Passkey verification.

## Tiered inference model

- **Tier 0 (Deterministic fallback)**: Local search (BM25) over bundled help/FAQ chunks so guidance works offline and on low-end devices.
- **Tier 1 (On-device AI, default)**: Local RAG + platform on-device LLM (Web Chrome Built-in AI, iOS Foundation Models, Android Gemini Nano / AICore).
- **Tier 2 (GitHub Models via GitHub App OAuth)**: First cloud BYOAI provider using OpenAI-compatible Chat Completions with expiring user tokens (`models:read`).
- **Tier 3 (Advanced settings, Phase 2+)**: OpenAI-compatible custom endpoints (keyless local Ollama/LM Studio first, encrypted BYOK only as an advanced fallback) and Google/OIDC providers.

## Phased rollout

- **Phase 1**: Bundled help corpus, `AiProvider` abstraction (Tier 0–2), GitHub App OAuth (stateless token exchange for Web PWA, direct PKCE on mobile), and the Chat/AI/Wallet UI shell.
- **Phase 2**: Explicit `github:<login>` `idp_verified` alias binding in Wallet, Chat-to-Wallet OID4VP explanation bridge, and unification with Profile E HITL approval UI.
- **Phase 3**: Advanced OpenAI-compatible custom endpoints (local Ollama / BYOK) and Google Cloud / Gemini integration.
