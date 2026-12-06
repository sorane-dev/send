# In-app guidance and AI assistant

**English** · [日本語](ai-assistant-and-byoai-ja.md)

soraneSend uses its bundled guide to answer questions about encrypted delivery,
the wallet, and delegated workflows. The public app is an evaluation environment
for synthetic data and test keys.

## Platform support

| Client | Built-in guidance | Optional inference |
| --- | --- | --- |
| [Web app](../../site/app/app.js) | The AI workspace searches the bundled guide. Auto mode selects an on-device model when the browser's `LanguageModel` API reports support, otherwise it uses local search. Initial model setup may require a download. | GitHub Models is an explicit provider choice and requires a configured GitHub App and OAuth exchange endpoint. |
| [Android](../../sdk/android/app/src/main/kotlin/dev/sorane/send/app/LocalGuideTab.kt) | The AI tab searches bundled articles and shows results in a question-and-answer interface. Questions and results are kept in memory. | Local article search is the shipped implementation. |
| [iOS](../../sdk/ios/SendApp/Sources/SendApp/LocalGuideTab.swift) | The AI tab searches bundled articles and shows results in a question-and-answer interface. The guide session stays in memory. | Local article search is the shipped implementation. |

The Web implementation exposes the `AiProvider` interface in
[`protocol/ai-assistant.ts`](../../protocol/ai-assistant.ts). It supports local
guide search, the browser's on-device model, and GitHub Models. Native model
providers and custom OpenAI-compatible endpoints remain design options.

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
