# In-app guidance and AI assistant

**English** · [日本語](ai-assistant-and-byoai-ja.md)

soraneSend uses its bundled guide to answer questions about encrypted delivery,
the wallet, and delegated workflows. The public app is an evaluation environment
for synthetic data and test keys.

## Platform support

| Client | Built-in guidance | Optional inference |
| --- | --- | --- |
| [Web app](../../site/app/app.js) | The AI workspace searches the bundled guide and optional offline Knowledge Pack (`govbot-ja`). Auto mode selects an on-device model when the browser's `LanguageModel` API reports support, otherwise it uses local search. Initial model setup may require a download. | GitHub Models is an explicit provider choice and requires a configured GitHub App and OAuth exchange endpoint. |
| [Android](../../sdk/android/app/src/main/kotlin/dev/sorane/send/app/LocalGuideTab.kt) | The AI tab searches bundled articles and the optional offline Knowledge Pack ([`KnowledgePack.kt`](../../sdk/android/send-core/src/main/kotlin/dev/sorane/send/KnowledgePack.kt)) with citation and contact cards. | When ML Kit GenAI Prompt is available on device, streams a summary from `<untrusted_knowledge_pack>` hits. |
| [iOS](../../sdk/ios/SendApp/Sources/SendApp/LocalGuideTab.swift) | The AI tab searches bundled articles and the optional offline Knowledge Pack ([`KnowledgePack.swift`](../../sdk/ios/SendKit/Sources/SendKit/KnowledgePack.swift)) with citation and contact cards. | On iOS 26 or later, Apple Foundation Models streams FAQ summaries when available. |

The Web implementation exposes the `AiProvider` interface in
[`protocol/ai-assistant.ts`](../../protocol/ai-assistant.ts). It supports local
guide search, the browser's on-device model, and GitHub Models. Custom OpenAI-compatible endpoints remain design options.

## Web context and user controls

| Context | Data included | When GitHub Models receives it |
| --- | --- | --- |
| Guide | The typed question, relevant bundled guide excerpts, and current workspace mode | Whenever GitHub Models is selected and the question is submitted |
| Chat | The latest text message in the active conversation and its sender label, when chat context is selected | After confirmation for the current request |
| Wallet metadata | DID prefix, passkey protection status, delegated agent count, and pending approval count, when wallet context is selected | After confirmation for the current request |

The app assembles context through explicit fields. It keeps wallet records,
portraits, attachment contents, and vault keys outside that path. Attached chat
text is limited to 1,200 characters and passed as untrusted reference text.
The field-level redaction covers specific key-like JSON fields. Keep sensitive
information out of both the typed question and attached chat text.

The AI workspace identifies the active provider. Cloud requests can include up
to six recent history entries from previous cloud turns without attached Chat
or Wallet context. A cloud turn with attached context requires fresh confirmation.
Model responses are displayed as text. Sending messages, presenting credentials,
and approving delegated actions use their own app flows.
See [Profile E delegation](agent-delegation-and-mcp.md) for scoped agent access
and approval rules.

## GitHub authentication and public aliases

The Web app starts GitHub App OAuth with PKCE and checks the returned state.
The [Worker OAuth handler](../../worker/github-oauth.ts) exchanges the code
using its configured GitHub App client ID and secret. Operators must configure
the exact callback URLs in `GITHUB_APP_ALLOWED_REDIRECT_URIS`; code exchange
fails closed when the allowlist is absent or empty.
The browser keeps the inference session in memory and sends inference requests
directly to GitHub Models. The relay exchange has no durable token store.

The Wallet's public `github:<login>` binding requires a separate, explicit
action. This flow verifies the GitHub account and registers the alias against the
current signed manifest. See [alias resolution](did-name-resolution.md) for the
trust model.

## Optional offline Knowledge Pack (Web / Android / iOS)

Web, Android, and iOS clients can optionally download the Sorane Knowledge Pack
v1 published at `faq.sorane.dev` (initially `govbot-ja`: all Govbot-derived
public FAQ topics and consultation offices) for offline local search and RAG
(see [`protocol/knowledge-pack.ts`](../../protocol/knowledge-pack.ts),
[`site/app/knowledge-pack-store.js`](../../site/app/knowledge-pack-store.js),
[`KnowledgePack.kt`](../../sdk/android/send-core/src/main/kotlin/dev/sorane/send/KnowledgePack.kt),
and [`KnowledgePack.swift`](../../sdk/ios/SendKit/Sources/SendKit/KnowledgePack.swift)).

- **Network boundary and verification**: Network traffic happens only when the
  user explicitly clicks fetch/update. File paths must be same-origin relative
  paths under the manifest URL, bounded to 16 MiB per file, and verified by
  exact byte length and SHA-256 before committing (native stores also re-verify
  SHA-256 on load). Queries and BM25F search run strictly offline on device.
- **Storage isolation**: Knowledge packs are stored separately from account keys
  and vaults — IndexedDB `sorane-send-knowledge-packs` (Web),
  `filesDir/knowledge-packs/` (Android), and
  `Application Support/knowledge-packs/` with `isExcludedFromBackup = true` (iOS)
  — and are loaded lazily on first use.
- Web Auto uses a ready local model. Select Browser Built-in AI to allow a model download.
  If local generation fails or is unavailable, the source cards remain available
  on all platforms. There is no automatic cloud retry.
- iOS encodes up to three matches as JSON with questions, answers, notices and
  contact details. A new question discards any unfinished summary.
- **Web prompt isolation and citations**: Up to 3 matched entries (~2,400 chars
  budget) are serialized as escaped JSON inside `<untrusted_knowledge_pack>`
  and treated strictly as untrusted reference data. Responses render DOM-only
  reference cards with full text disclosure, `official-referral` notices,
  validated links, contact `tel:` channels, publisher/edition/checked-at
  attribution, and license link.
- **Scope separation**: Bundled app guidance (`SEND_HELP_CORPUS`) and external
  knowledge packs remain logically separate with a scope selector (`all`,
  `send-guide`, `knowledge-pack`). Public pack snippets stay at `L0_help`; cloud
  consent requirements for `L1`/`L2` attached context remain unchanged.
