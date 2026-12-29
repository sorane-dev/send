// SPDX-License-Identifier: MIT OR Apache-2.0
// Built-in AI assistant (Tier 0-2 BYOAI), Govbot knowledge pack, and GitHub App OAuth UI for /lab/.

import {
  listDelegatedAgents,
} from '../app/protocol/agent-workflow.js';
import {
  DEFAULT_GITHUB_MODEL,
  GitHubModelsProvider,
  LocalHelpSearchProvider,
  OnDeviceLanguageModelProvider,
  bindGitHubAliasWithOAuthSession,
  buildGitHubAppAuthorizeUrl,
  buildGuardedMessages,
  createPkceChallenge,
  exchangeGitHubAppCode,
  isGitHubTokenExpired,
} from '../app/protocol/ai-assistant.js';
import {
  DEFAULT_GOVBOT_PACK_MANIFEST_URL,
  fetchVerifiedKnowledgePack,
  prepareKnowledgePack,
  safeExternalHttpUrl,
  safeTelHref,
  searchKnowledgePack,
} from '../app/protocol/knowledge-pack.js';
import {
  deleteKnowledgePack,
  readKnowledgePack,
  saveKnowledgePack,
} from './knowledge-pack-store.js';

const STORAGE_GH_OAUTH_PENDING = 'sorane_send_gh_pkce_pending_v1';

export function createAiUi({
  state,
  $,
  toast,
  saveState,
  getRelayApiBase,
  getSafeSessionStorage,
  setWorkspaceMode,
  renderWalletView,
  getProcedureGuide,
}) {
  const localHelpProvider = new LocalHelpSearchProvider();
  const onDeviceProvider = new OnDeviceLanguageModelProvider();
  const githubModelsProvider = new GitHubModelsProvider({
    getSession: () => state.githubAiSession,
  });

  async function resolveActiveAiProvider() {
    const mode = state.aiProviderMode || 'auto';
    if (mode === 'local-search') return localHelpProvider;
    if (mode === 'github-models') return githubModelsProvider;
    if (mode === 'on-device') {
      if (await onDeviceProvider.isAvailable(true)) return onDeviceProvider;
      return localHelpProvider;
    }
    // auto: prefer Tier 1 on-device LLM when available, otherwise Tier 0 local BM25 help
    if (await onDeviceProvider.isAvailable()) return onDeviceProvider;
    return localHelpProvider;
  }

  async function updateAiTrustUi() {
    const provider = await resolveActiveAiProvider();
    const isCloud = provider.capabilities.trustZone === 'external_cloud';
    const badge = $('ai-trust-badge');
    if (badge) {
      badge.className = `trust-badge ${isCloud ? 'cloud' : 'local'}`;
      if (isCloud) {
        badge.textContent = '☁️ GitHub Models (External Cloud)';
      } else if (provider.capabilities.id === 'on-device') {
        badge.textContent = '🔒 On-device AI (Offline)';
      } else {
        badge.textContent = '🔒 Local Guide Search (Offline)';
      }
    }

    const attachChat = Boolean($('ai-attach-chat')?.checked);
    const attachWallet = Boolean($('ai-attach-wallet')?.checked);
    const attachProcedure = Boolean($('ai-attach-procedure')?.checked && getProcedureGuide());
    const needsConsent = isCloud && (attachChat || attachWallet || attachProcedure);
    $('ai-cloud-consent-row')?.classList.toggle('hidden', !needsConsent);
    if (!needsConsent && $('ai-cloud-consent')) {
      $('ai-cloud-consent').checked = false;
    }

    const ghConnected = Boolean(state.githubAiSession && !isGitHubTokenExpired(state.githubAiSession));
    const summaryEl = $('ai-github-summary');
    if (summaryEl) {
      summaryEl.textContent = ghConnected
        ? `GitHub App BYOAI (Connected${state.githubAiSession.login ? `: @${state.githubAiSession.login}` : ''} — short-lived token in memory)`
        : 'GitHub App BYOAI (Not connected — optional)';
    }
    $('btn-github-disconnect')?.classList.toggle('hidden', !ghConnected);
  }

  const GOVBOT_PACK_ID = 'govbot-ja';

  function updateKnowledgePackUi() {
    const summary = $('ai-pack-summary');
    const status = $('ai-pack-status');
    const syncBtn = $('btn-pack-sync');
    const delBtn = $('btn-pack-delete');
    const scopeSelect = $('ai-knowledge-scope');
    const packOption = scopeSelect?.querySelector('option[value="knowledge-pack"]');
    const pack = state.knowledgePack;

    if (syncBtn) syncBtn.disabled = state.knowledgePackBusy;
    if (delBtn) {
      delBtn.classList.toggle('hidden', !pack);
      delBtn.disabled = state.knowledgePackBusy;
    }
    if (packOption) {
      packOption.disabled = !pack;
    }
    if (!pack && state.knowledgeScope === 'knowledge-pack') {
      state.knowledgeScope = 'all';
      if (scopeSelect) scopeSelect.value = 'all';
    }

    if (pack) {
      const m = pack.manifest;
      const total = m.counts.total.toLocaleString('ja-JP');
      const faqCount = m.counts.faq.toLocaleString('ja-JP');
      const contactCount = m.counts.contact.toLocaleString('ja-JP');
      const checkedDate = m.checkedAt.slice(0, 10);
      const totalMb = ((m.files.records.bytes + m.files.index.bytes) / (1024 * 1024)).toFixed(1);
      if (summary) {
        summary.textContent = `行政FAQ オフラインパック (Govbot — ${m.source.workbookDate}版 / ${total}件)`;
      }
      if (status) {
        status.textContent = state.knowledgePackBusy
          ? '更新を確認中…'
          : `保存済み：FAQ ${faqCount}件・窓口 ${contactCount}件（${m.source.workbookDate}版 / 確認日 ${checkedDate} / ${totalMb} MiB raw）`;
      }
    } else {
      if (summary) {
        summary.textContent = '行政FAQ オフラインパック (Govbot — 未取得)';
      }
      if (status) {
        status.textContent = state.knowledgePackBusy
          ? 'パックを取得・検証中…'
          : '未取得（オンライン時に「パックを取得 / 更新」で保存できます）';
      }
    }
  }

  async function ensureKnowledgePackLoaded() {
    if (state.knowledgePackLoadAttempted) return state.knowledgePack;
    state.knowledgePackLoadAttempted = true;
    try {
      const saved = await readKnowledgePack(GOVBOT_PACK_ID);
      if (saved && saved.manifest && Array.isArray(saved.records) && saved.index) {
        state.knowledgePack = prepareKnowledgePack(saved);
      }
    } catch (err) {
      console.warn('Failed to load offline knowledge pack:', err);
    }
    updateKnowledgePackUi();
    return state.knowledgePack;
  }

  async function syncGovbotKnowledgePack() {
    if (state.knowledgePackBusy) return;
    state.knowledgePackBusy = true;
    updateKnowledgePackUi();
    try {
      await ensureKnowledgePackLoaded();
      const existingVersion = state.knowledgePack?.manifest?.version;
      const result = await fetchVerifiedKnowledgePack(DEFAULT_GOVBOT_PACK_MANIFEST_URL, { existingVersion });
      if (result.status === 'up-to-date') {
        toast(`行政FAQパックは最新です（${result.manifest.source.workbookDate}版）`);
        return;
      }
      const saved = await saveKnowledgePack(result.pack);
      state.knowledgePack = prepareKnowledgePack(saved || result.pack);
      state.knowledgePackLoadAttempted = true;
      toast(`行政FAQパックを保存しました（${result.pack.manifest.counts.total.toLocaleString('ja-JP')}件）`);
    } catch (err) {
      toast(`パック取得に失敗しました: ${err.message}`, 'err');
    } finally {
      state.knowledgePackBusy = false;
      updateKnowledgePackUi();
    }
  }

  async function removeGovbotKnowledgePack() {
    if (state.knowledgePackBusy) return;
    state.knowledgePackBusy = true;
    updateKnowledgePackUi();
    try {
      await deleteKnowledgePack(GOVBOT_PACK_ID);
      state.knowledgePack = null;
      if (state.knowledgeScope === 'knowledge-pack') {
        state.knowledgeScope = 'all';
        if ($('ai-knowledge-scope')) $('ai-knowledge-scope').value = 'all';
      }
      toast('行政FAQパックを削除しました');
    } catch (err) {
      toast(`パック削除に失敗しました: ${err.message}`, 'err');
    } finally {
      state.knowledgePackBusy = false;
      updateKnowledgePackUi();
    }
  }

  function appendSafeExternalLink(parent, href, label) {
    const safe = safeExternalHttpUrl(href);
    if (!safe) return false;
    const a = document.createElement('a');
    a.href = safe;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = label;
    parent.appendChild(a);
    return true;
  }

  function buildKnowledgePackReferenceCards(references) {
    const manifest = references?.manifest;
    const hits = references?.hits;
    if (!manifest || !Array.isArray(hits) || hits.length === 0) return null;

    const container = document.createElement('div');
    container.className = 'ai-references';

    const heading = document.createElement('div');
    heading.className = 'ai-ref-heading';
    heading.textContent = `参照元（${manifest.title}）`;
    container.appendChild(heading);

    hits.forEach((hit, idx) => {
      const r = hit.record;
      const card = document.createElement('div');
      card.className = 'ai-ref-card';

      const head = document.createElement('div');
      head.className = 'ai-ref-head';
      const num = document.createElement('span');
      num.className = 'ai-ref-num';
      num.textContent = `[${idx + 1}]`;
      head.appendChild(num);

      if (!appendSafeExternalLink(head, r.pageUrl, r.question)) {
        const titleSpan = document.createElement('span');
        titleSpan.textContent = r.question;
        head.appendChild(titleSpan);
      }

      const badge = document.createElement('span');
      badge.className = 'ai-ref-badge';
      badge.textContent = r.kind === 'contact' ? '相談窓口' : (r.agency ? `${r.topic} · ${r.agency}` : r.topic);
      head.appendChild(badge);
      card.appendChild(head);

      if (r.answerStatus === 'official-referral' && r.answerReferralUrl) {
        const warn = document.createElement('div');
        warn.className = 'ai-ref-referral';
        warn.append('※ 公式案内をご確認ください: ');
        appendSafeExternalLink(warn, r.answerReferralUrl, r.answerReferralUrl);
        card.appendChild(warn);
      }

      const details = document.createElement('details');
      details.className = 'ai-ref-details';
      const sum = document.createElement('summary');
      sum.textContent = r.kind === 'contact' ? '窓口の詳細を表示' : '原文を表示';
      details.appendChild(sum);
      const body = document.createElement('div');
      body.className = 'ai-ref-body';
      body.textContent = r.answer;
      details.appendChild(body);
      card.appendChild(details);

      const linksRow = document.createElement('div');
      linksRow.className = 'ai-ref-links';
      if (r.agencyUrl) {
        appendSafeExternalLink(linksRow, r.agencyUrl, `${r.agency || '所管機関'}の公式案内`);
      }
      if (Array.isArray(r.links)) {
        for (const link of r.links.slice(0, 3)) {
          appendSafeExternalLink(linksRow, link.url, link.label || '関連リンク');
        }
      }
      if (r.contact) {
        for (const ch of r.contact.channels || []) {
          if (ch.kind === 'phone') {
            const tel = safeTelHref(ch.number);
            if (tel) {
              const a = document.createElement('a');
              a.href = tel;
              a.textContent = `☎ ${ch.label || ch.number}`;
              linksRow.appendChild(a);
            }
          } else {
            appendSafeExternalLink(linksRow, ch.url, ch.label || 'Web窓口');
          }
        }
        if (r.contact.hours) {
          const hoursEl = document.createElement('span');
          hoursEl.className = 'small muted';
          hoursEl.textContent = `受付: ${r.contact.hours}`;
          linksRow.appendChild(hoursEl);
        }
      }
      if (linksRow.childNodes.length > 0) {
        card.appendChild(linksRow);
      }

      container.appendChild(card);
    });

    const footer = document.createElement('div');
    footer.className = 'ai-ref-footer';
    const roleLabel = manifest.source.role === 'distribution' ? '（配布元）' : '';
    footer.append(
      `出典: ${manifest.source.publisher} Govbot${roleLabel} · ${manifest.source.workbookDate}版 · 確認日 ${manifest.checkedAt.slice(0, 10)} · `,
    );
    appendSafeExternalLink(footer, manifest.source.licenseUrl, '利用条件');
    container.appendChild(footer);

    return container;
  }

  function renderAiMessages() {
    const box = $('ai-messages');
    if (!box) return;
    box.textContent = '';

    const list = state.aiMessages.length > 0
      ? state.aiMessages
      : [{
        role: 'assistant',
        meta: '🔒 Local-first AI',
        content: 'soraneSend の使い方・暗号設計・Wallet・Profile E 委任について質問できます。\n「行政FAQ オフラインパック」を取得すると、総務省 Govbot 由来の公開FAQ・相談窓口も端末内（オフライン）で検索できます。',
      }];

    for (const msg of list) {
      const row = document.createElement('div');
      row.className = `msg ${msg.role === 'user' ? 'out' : 'in'}`;
      const bubble = document.createElement('div');
      bubble.className = 'bubble';
      if (msg.meta) {
        const metaEl = document.createElement('div');
        metaEl.className = 'ai-meta-tag';
        metaEl.textContent = msg.meta;
        bubble.appendChild(metaEl);
      }
      const textEl = document.createElement('div');
      textEl.className = 'ai-message-content';
      textEl.textContent = msg.content;
      bubble.appendChild(textEl);
      const refsEl = buildKnowledgePackReferenceCards(msg.references);
      if (refsEl) bubble.appendChild(refsEl);
      row.appendChild(bubble);
      box.appendChild(row);
    }
    if (list.at(-1)?.references) {
      box.lastElementChild.scrollIntoView({ block: 'start' });
    } else {
      box.scrollTop = box.scrollHeight;
    }
  }

  function collectSelectedAiContext() {
    /** @type {import('../app/protocol/ai-assistant.js').AiContextInput & Record<string, any>} */
    const context = { activeMode: /** @type {'chat' | 'wallet' | 'ai'} */ (state.activeMode) };

    if ($('ai-attach-chat')?.checked && state.activePeer) {
      const peer = state.contacts[state.activePeer];
      const msgs = state.messages[state.activePeer] || [];
      const latest = msgs[msgs.length - 1];
      if (latest?.text) {
        context.selectedMessage = {
          senderLabel: latest.dir === 'in' ? (peer?.label || peer?.alias || 'Peer') : 'You',
          text: latest.text,
          ts: latest.ts,
        };
      }
    }

    if ($('ai-attach-wallet')?.checked && state.identity) {
      const agents = state.identity.manifest ? listDelegatedAgents(state.identity.manifest) : [];
      context.walletMetadata = {
        didPrefix: state.identity.did?.slice(0, 28),
        passkeyProtected: Boolean(state.identity.passkeyProtected),
        delegatedAgentCount: agents.length,
        pendingApprovalCount: state.pendingApprovals.length,
      };
    }
    const currentGuide = getProcedureGuide();
    if ($('ai-attach-procedure')?.checked && currentGuide) context.procedureGuide = currentGuide;

    return context;
  }

  async function handleAiQuestion(rawQuestion) {
    const question = String(rawQuestion || '').trim();
    if (!question || state.aiQuestionInFlight) return;

    const sendBtn = $('btn-ai-send');
    let assistantEntry;
    let summarizing = false;
    state.aiQuestionInFlight = true;
    if (sendBtn) sendBtn.disabled = true;
    try {
      await ensureKnowledgePackLoaded();
      const context = collectSelectedAiContext();
      const scope = state.knowledgeScope || 'all';
      context.knowledgeScope = /** @type {import('../app/protocol/ai-assistant.js').KnowledgeScope} */ (scope);

      let packReferences = null;
      if (state.knowledgePack && scope !== 'send-guide') {
        const hits = searchKnowledgePack(state.knowledgePack, question, { limit: 3 });
        if (hits.length > 0) {
          context.knowledgePack = { manifest: state.knowledgePack.manifest, hits };
          packReferences = { manifest: state.knowledgePack.manifest, hits };
        }
      }

      const consent = $('ai-cloud-consent');
      const cloudConsentGranted = Boolean(consent?.checked);
      if (consent) consent.checked = false;

      const provider = scope === 'knowledge-pack' && !packReferences
        ? localHelpProvider : await resolveActiveAiProvider();
      summarizing = provider === onDeviceProvider && Boolean(packReferences)
        && !context.selectedMessage && !context.walletMetadata && !context.procedureGuide;
      const { trustZone, label } = provider.capabilities;
      const { messages, contextLevel } = buildGuardedMessages({
        userQuery: question,
        trustZone,
        context,
        cloudConsentGranted,
        history: state.aiMessages,
      });

      state.aiMessages.push({ role: 'user', content: question, trustZone, contextLevel });
      assistantEntry = {
        role: 'assistant',
        meta: summarizing ? '🔒 端末内AI要約（参考） · Govbot' : `${trustZone === 'external_cloud' ? '☁️' : '🔒'} ${label} · ${contextLevel}${packReferences ? ' · Govbot' : ''}`,
        content: summarizing ? '端末内AIで要約中…' : '…',
        trustZone,
        contextLevel,
        references: packReferences,
      };
      state.aiMessages.push(assistantEntry);
      renderAiMessages();

      let accumulated = '';
      const model = $('ai-github-model')?.value || DEFAULT_GITHUB_MODEL;
      for await (const chunk of provider.complete({ messages, model })) {
        accumulated += chunk;
        assistantEntry.content = accumulated;
        const box = $('ai-messages');
        const content = box?.lastElementChild?.querySelector('.ai-message-content');
        if (content) {
          content.textContent = accumulated;
          if (!packReferences) box.scrollTop = box.scrollHeight;
        }
      }
      if (!accumulated.trim()) {
        if (summarizing) throw new Error('Empty FAQ summary');
        assistantEntry.content = '(No response returned)';
        renderAiMessages();
      }
    } catch (err) {
      if (summarizing && assistantEntry) {
        assistantEntry.meta = '🔒 行政FAQ検索 · Govbot';
        assistantEntry.content = '要約を生成できませんでした。下の参照元で回答をご確認ください。';
        renderAiMessages();
        const source = $('ai-messages')?.lastElementChild?.querySelector('.ai-ref-details');
        if (source) source.open = true;
        return;
      }
      if (assistantEntry) {
        assistantEntry.content = `Error: ${err.message}`;
        assistantEntry.trustZone = undefined;
        renderAiMessages();
      }
      toast(err.message, 'err');
    } finally {
      state.aiQuestionInFlight = false;
      if (sendBtn) sendBtn.disabled = false;
    }
  }

  async function startGitHubAppConnect(purpose = 'ai_inference') {
    const clientId = $('ai-github-client-id')?.value?.trim() || '';
    const exchangeUrl = $('ai-github-exchange-url')?.value?.trim()
      || `${getRelayApiBase(state.identity?.relayUrl)}/oauth/github/exchange`;
    if (!clientId) {
      throw new Error('GitHub App Client ID is required (configure it in AI -> GitHub App BYOAI).');
    }
    if (purpose === 'wallet_github_alias' && !state.identity?.manifest) {
      throw new Error('Create or restore your Send identity before binding github:<login>.');
    }
    const redirectUri = `${location.origin}${location.pathname}`;
    const pkce = await createPkceChallenge();
    const ss = getSafeSessionStorage();
    ss?.setItem(STORAGE_GH_OAUTH_PENDING, JSON.stringify({
      codeVerifier: pkce.codeVerifier,
      state: pkce.state,
      exchangeUrl,
      redirectUri,
      purpose,
    }));
    const authUrl = buildGitHubAppAuthorizeUrl({
      clientId,
      redirectUri,
      state: pkce.state,
      codeChallenge: pkce.codeChallenge,
    });
    location.assign(authUrl);
  }

  async function handleGitHubOAuthCallbackIfPresent() {
    const search = typeof location !== 'undefined' ? location?.search : '';
    if (!search) return;
    const params = new URLSearchParams(search);
    const code = params.get('code');
    const returnedState = params.get('state');
    if (!code || !returnedState) return;

    const ss = getSafeSessionStorage();
    const rawPending = ss?.getItem(STORAGE_GH_OAUTH_PENDING);
    if (!rawPending) return;
    ss?.removeItem(STORAGE_GH_OAUTH_PENDING);

    try {
      const pending = JSON.parse(rawPending);
      if (pending.state !== returnedState) {
        throw new Error('GitHub OAuth state mismatch');
      }
      const purpose = pending.purpose === 'wallet_github_alias' ? 'wallet_github_alias' : 'ai_inference';
      const session = await exchangeGitHubAppCode({
        exchangeEndpoint: pending.exchangeUrl,
        code,
        codeVerifier: pending.codeVerifier,
        redirectUri: pending.redirectUri,
        purpose,
      });
      globalThis.history?.replaceState?.({}, '', location.pathname);

      if (purpose === 'wallet_github_alias') {
        if (!state.identity?.manifest) {
          throw new Error('No active Send identity to bind github:<login>.');
        }
        const bound = await bindGitHubAliasWithOAuthSession({
          relayApiBase: getRelayApiBase(state.identity.relayUrl),
          session,
          manifest: state.identity.manifest,
          displayName: state.identity.displayName,
        });
        const existing = Array.isArray(state.identity.verifiedAliases) ? state.identity.verifiedAliases : [];
        state.identity.verifiedAliases = [...new Set([...existing, bound.aliasKey])];
        saveState();
        setWorkspaceMode('wallet');
        renderWalletView();
        toast(`Verified and bound ${bound.aliasKey} (${bound.trustLevel})`);
        return;
      }

      state.githubAiSession = session;
      state.aiProviderMode = 'github-models';
      if ($('ai-provider-select')) $('ai-provider-select').value = 'github-models';
      setWorkspaceMode('ai');
      await updateAiTrustUi();
      toast('GitHub App connected for private BYOAI (short-lived token in memory)');
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  return {
    updateAiTrustUi,
    updateKnowledgePackUi,
    ensureKnowledgePackLoaded,
    syncGovbotKnowledgePack,
    removeGovbotKnowledgePack,
    renderAiMessages,
    handleAiQuestion,
    startGitHubAppConnect,
    handleGitHubOAuthCallbackIfPresent,
  };
}
