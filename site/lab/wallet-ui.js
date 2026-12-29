// SPDX-License-Identifier: MIT OR Apache-2.0
// Encrypted credential wallet, selective disclosure, and OID4VP request UI for /lab/.

import {
  sealDeliveryEnvelope,
} from '../app/protocol/delivery-envelope.js';
import {
  deliverEnvelopeToRelays,
} from '../app/protocol/delivery-client.js';
import {
  DEFAULT_PUBLIC_RELAY_URL,
  createPasskeyWithPrf,
  evaluatePasskeyPrf,
  isWebAuthnSupported,
  unwrapVaultWithPassphrase,
  unwrapVaultWithPrfSecret,
  wrapVaultWithPassphrase,
  wrapVaultWithPrfSecret,
} from '../app/protocol/findability.js';
import {
  isIndividualNumberClaim,
  presentDigitalCredentialBrowser,
  validateDcqlPolicy,
} from '../app/protocol/oid4vp-mdoc.js';
import {
  checkChatMdocRequest,
  createChatMdocRequest,
} from '../app/protocol/chat-oid4vp.js';
import {
  CARD_KINDS,
  KIND_SELECTIVE_DISCLOSURE,
  buildNonPiiWalletIndex,
  buildOid4vpRequestEnvelopePayload,
  cardKindTitle,
  encodeSelectiveDisclosure,
  formatMyNumberDigits,
  formatSexLabel,
  friendlyClaimLabel,
  isSensitiveClaimKey,
  parseOid4vpRequestPayload,
} from './wallet-codec.js';

export const STORAGE_WALLET_VAULT = 'sorane_send_wallet_vault_v1';
export const STORAGE_WALLET_INDEX = 'sorane_send_wallet_index_v1';

export function createWalletUi({
  state,
  $,
  toast,
  saveState,
  ensureUnlockedPrivateKeys,
  formatTime,
  fetchManifest,
  openChat,
  openNewChat,
  liveMdocSessions,
  setWorkspaceMode,
  renderChatList,
  renderActiveChat,
  renderShell,
}) {
  function isDigitalCredentialsSupported() {
    return typeof navigator !== 'undefined'
      && typeof navigator.credentials?.get === 'function'
      && (typeof window !== 'undefined' && 'DigitalCredential' in window);
  }

  function updateDcApiStatus() {
    const el = $('wallet-dc-status-text');
    if (!el) return;
    if (isDigitalCredentialsSupported()) {
      el.textContent = '✓ Digital Credentials API に対応しています。OS / ブラウザウォレットから直接提示できます。';
    } else {
      el.textContent = 'このブラウザでは Digital Credentials API は未対応です。端末内暗号化ウォレットから選択的開示できます。';
    }
  }

  async function persistWalletCards(cards, passphrase = '') {
    const index = buildNonPiiWalletIndex(cards);
    const hasAny = index.length > 0;
    if (!hasAny) {
      localStorage.removeItem(STORAGE_WALLET_VAULT);
      localStorage.removeItem(STORAGE_WALLET_INDEX);
      state.walletIndex = [];
      state.walletCards = {};
      renderWallet();
      return;
    }

    const plaintext = JSON.stringify({ v: 1, cards });
    const existingRaw = localStorage.getItem(STORAGE_WALLET_VAULT);
    const existingEnv = existingRaw ? JSON.parse(existingRaw) : null;
    let envelope = null;

    const trimmedPass = (passphrase || '').trim();
    if (trimmedPass) {
      envelope = await wrapVaultWithPassphrase(trimmedPass, plaintext);
    } else if (existingEnv?.kdf === 'webauthn-prf-hkdf-sha256' && isWebAuthnSupported()) {
      const res = await evaluatePasskeyPrf(existingEnv.credentialId);
      envelope = await wrapVaultWithPrfSecret(res.prfSecret, plaintext, {
        credentialId: existingEnv.credentialId,
        rpId: location.hostname,
      });
    } else if (isWebAuthnSupported()) {
      try {
        const created = await createPasskeyWithPrf(state.identity?.displayName || 'Sorane Wallet');
        if (created.prfSupported && created.prfSecret) {
          envelope = await wrapVaultWithPrfSecret(created.prfSecret, plaintext, {
            credentialId: created.credentialId,
            rpId: location.hostname,
          });
        }
      } catch {
        // fall through to passphrase prompt
      }
    }

    if (!envelope) {
      const fallbackPass = prompt('ウォレットを暗号化するためのパスフレーズを入力してください（Passkey PRF非対応環境）');
      if (!fallbackPass) {
        throw new Error('ウォレット保存には Passkey またはパスフレーズが必要です');
      }
      envelope = await wrapVaultWithPassphrase(fallbackPass, plaintext);
    }

    localStorage.setItem(STORAGE_WALLET_VAULT, JSON.stringify(envelope));
    localStorage.setItem(STORAGE_WALLET_INDEX, JSON.stringify(index));
    state.walletIndex = index;
    state.walletCards = cards;
    renderWallet();
  }

  async function unlockWallet() {
    const raw = localStorage.getItem(STORAGE_WALLET_VAULT);
    if (!raw) {
      state.walletCards = {};
      renderWallet();
      return state.walletCards;
    }
    const envelope = JSON.parse(raw);
    let plaintext;
    if (envelope.kdf === 'webauthn-prf-hkdf-sha256') {
      const res = await evaluatePasskeyPrf(envelope.credentialId);
      plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
    } else {
      const pass = $('card-vault-passphrase')?.value?.trim()
        || prompt('ウォレット保護パスフレーズを入力してください');
      if (!pass) throw new Error('パスフレーズがキャンセルされました');
      plaintext = await unwrapVaultWithPassphrase(pass, envelope);
    }
    const parsed = JSON.parse(plaintext);
    state.walletCards = parsed.cards || {};
    state.walletIndex = buildNonPiiWalletIndex(state.walletCards);
    localStorage.setItem(STORAGE_WALLET_INDEX, JSON.stringify(state.walletIndex));
    renderWallet();
    toast('ウォレットのロックを解除しました');
    return state.walletCards;
  }

  function lockWallet(silent = false) {
    state.walletCards = null;
    state.myNumberFlipped = false;
    state.myNumberRevealed = false;
    if (state.disclosureContext?.source === 'dcapi') {
      $('disclosure-claims-list').replaceChildren();
    } else {
      clearDisclosure();
      const dialog = $('modal-disclosure');
      if (dialog?.open) dialog.close();
    }
    renderWallet();
    if (!silent) toast('ウォレットをロックしました');
  }

  function buildCardField(label, value, prominent = false) {
    const wrap = document.createElement('div');
    const l = document.createElement('span');
    l.className = 'id-card-label';
    l.textContent = label;
    const v = document.createElement('span');
    v.className = `id-card-val${prominent ? ' prominent' : ''}`;
    v.textContent = value || '—';
    wrap.append(l, v);
    return wrap;
  }

  function buildLockedCardElement(summary) {
    const card = document.createElement('article');
    const isMyNumber = summary.kind === CARD_KINDS.MY_NUMBER_CARD;
    const isLicence = summary.kind === CARD_KINDS.DRIVING_LICENCE;
    const isPassport = summary.kind === CARD_KINDS.PASSPORT;

    card.className = isMyNumber
      ? 'id-card id-card-mynumber'
      : isLicence
        ? 'id-card id-card-licence'
        : 'id-card id-card-passport';

    if (isLicence) {
      const bar = document.createElement('div');
      bar.className = 'id-card-licence-bar';
      bar.innerHTML = '<span>運転免許証</span><span class="id-card-pill">🔒 ロック中</span>';
      const body = document.createElement('div');
      body.className = 'id-card-licence-body';
      const grid = document.createElement('div');
      grid.className = 'id-card-grid';
      const photo = document.createElement('div');
      photo.className = 'id-card-photo';
      photo.textContent = '🔒';
      const fields = document.createElement('div');
      fields.className = 'id-card-fields';
      fields.append(
        buildCardField('氏名', '•••• ••••', true),
        buildCardField('状態', 'Passkey / パスフレーズ保護中'),
      );
      grid.append(photo, fields);
      const actions = document.createElement('div');
      actions.className = 'id-card-actions';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'id-card-btn primary';
      btn.textContent = 'ロック解除して券面を表示';
      btn.addEventListener('click', () => unlockWallet().catch((e) => toast(e.message, 'err')));
      actions.appendChild(btn);
      body.append(grid, actions);
      card.append(bar, body);
      return card;
    }

    const head = document.createElement('div');
    head.className = 'id-card-head';
    const titleWrap = document.createElement('div');
    const kicker = document.createElement('div');
    kicker.className = 'id-card-kicker';
    kicker.textContent = isPassport ? 'JAPAN PASSPORT' : 'INDIVIDUAL NUMBER CARD';
    const title = document.createElement('div');
    title.className = 'id-card-title';
    title.textContent = cardKindTitle(summary.kind);
    titleWrap.append(kicker, title);
    const pill = document.createElement('span');
    pill.className = 'id-card-pill';
    pill.textContent = '🔒 ロック中';
    head.append(titleWrap, pill);

    const grid = document.createElement('div');
    grid.className = 'id-card-grid';
    const photo = document.createElement('div');
    photo.className = 'id-card-photo';
    photo.textContent = isPassport ? '🛂' : '🔒';
    const fields = document.createElement('div');
    fields.className = 'id-card-fields';
    fields.append(
      buildCardField(isPassport ? '旅券データ' : '氏名', '•••• ••••', true),
      buildCardField('保護状態', summary.hasIndividualNumber ? '個人番号含む暗号化保存済み' : '暗号化保存済み'),
    );
    grid.append(photo, fields);

    const actions = document.createElement('div');
    actions.className = 'id-card-actions';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'id-card-btn primary';
    btn.textContent = 'ロック解除して券面を表示';
    btn.addEventListener('click', () => unlockWallet().catch((e) => toast(e.message, 'err')));
    actions.appendChild(btn);

    card.append(head, grid, actions);
    return card;
  }

  function buildUnlockedCardElement(kind, data) {
    const card = document.createElement('article');

    const buildFooterActions = (extraButtons = []) => {
      const actions = document.createElement('div');
      actions.className = 'id-card-actions';
      for (const b of extraButtons) actions.appendChild(b);

      const presentBtn = document.createElement('button');
      presentBtn.type = 'button';
      presentBtn.className = 'id-card-btn primary';
      presentBtn.textContent = 'トークで提示';
      presentBtn.addEventListener('click', () => {
        if (!state.activePeer) {
          setWorkspaceMode('chat');
          toast('提示先のトークを選択してから 🪪 を押してください');
          return;
        }
        openSelectiveDisclosureModal(null, kind).catch((e) => toast(e.message, 'err'));
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'id-card-btn danger';
      delBtn.textContent = '削除';
      delBtn.addEventListener('click', () => deleteWalletCard(kind).catch((e) => toast(e.message, 'err')));

      actions.append(presentBtn, delBtn);
      return actions;
    };

    if (kind === CARD_KINDS.MY_NUMBER_CARD) {
      const flipped = state.myNumberFlipped;
      card.className = flipped ? 'id-card id-card-mynumber-back' : 'id-card id-card-mynumber';

      const head = document.createElement('div');
      head.className = 'id-card-head';
      const titleWrap = document.createElement('div');
      const kicker = document.createElement('div');
      kicker.className = 'id-card-kicker';
      kicker.textContent = flipped ? '個人番号カード（裏面）' : '個人番号カード（表面）';
      const title = document.createElement('div');
      title.className = 'id-card-title';
      title.textContent = 'マイナンバーカード';
      titleWrap.append(kicker, title);

      const flipBtn = document.createElement('button');
      flipBtn.type = 'button';
      flipBtn.className = 'id-card-btn';
      flipBtn.textContent = flipped ? '表面を表示' : '裏面（個人番号）';
      flipBtn.addEventListener('click', () => {
        state.myNumberFlipped = !state.myNumberFlipped;
        if (!state.myNumberFlipped) state.myNumberRevealed = false;
        renderWallet();
      });
      head.append(titleWrap, flipBtn);
      card.appendChild(head);

      if (!flipped) {
        const grid = document.createElement('div');
        grid.className = 'id-card-grid';
        const photo = document.createElement('div');
        photo.className = 'id-card-photo';
        photo.textContent = '🪪';
        const fields = document.createElement('div');
        fields.className = 'id-card-fields';
        fields.append(
          buildCardField('氏名', data.name, true),
          buildCardField('住所', data.address || '—'),
          buildCardField('生年月日 / 性別', `${data.dateOfBirth || '—'} · ${formatSexLabel(data.sex)}`),
        );
        if (data.expiryDate) fields.append(buildCardField('有効期限', data.expiryDate));
        grid.append(photo, fields);
        card.appendChild(grid);
      } else {
        const box = document.createElement('div');
        box.className = 'id-card-mynumber-box';
        const topRow = document.createElement('div');
        topRow.className = 'id-card-mynumber-top';
        const chip = document.createElement('span');
        chip.className = 'id-card-chip';
        const lbl = document.createElement('span');
        lbl.className = 'id-card-label';
        lbl.textContent = '個人番号（12桁）';
        topRow.append(lbl, chip);
        box.appendChild(topRow);

        const digits = document.createElement('div');
        digits.className = 'id-card-digits';
        const hasNum = Boolean(data.individualNumber && String(data.individualNumber).trim());
        digits.textContent = !hasNum
          ? '未保存'
          : (state.myNumberRevealed ? formatMyNumberDigits(data.individualNumber) : '•••• •••• ••••');
        box.appendChild(digits);

        if (hasNum) {
          const revBtn = document.createElement('button');
          revBtn.type = 'button';
          revBtn.className = 'id-card-btn mt-xs';
          revBtn.textContent = state.myNumberRevealed ? '番号を隠す' : '個人番号を表示';
          revBtn.addEventListener('click', () => {
            state.myNumberRevealed = !state.myNumberRevealed;
            renderWallet();
          });
          box.appendChild(revBtn);
        }
        card.appendChild(box);
      }

      card.appendChild(buildFooterActions());
      return card;
    }

    if (kind === CARD_KINDS.DRIVING_LICENCE) {
      card.className = 'id-card id-card-licence';
      const bar = document.createElement('div');
      bar.className = 'id-card-licence-bar';
      bar.innerHTML = '<span>運転免許証</span><span class="id-card-pill">優良 / 本人確認</span>';
      const body = document.createElement('div');
      body.className = 'id-card-licence-body';
      const grid = document.createElement('div');
      grid.className = 'id-card-grid';
      const photo = document.createElement('div');
      photo.className = 'id-card-photo';
      photo.textContent = '🚗';
      const fields = document.createElement('div');
      fields.className = 'id-card-fields';
      fields.append(
        buildCardField('氏名', data.name, true),
        buildCardField('住所', data.address || '—'),
        buildCardField('生年月日', data.dateOfBirth || '—'),
      );
      if (data.expiryDate) fields.append(buildCardField('有効期限', data.expiryDate));
      grid.append(photo, fields);
      body.append(grid, buildFooterActions());
      card.append(bar, body);
      return card;
    }

    // Electronic Passport (unlocked data page)
    card.className = 'id-card id-card-passport-unlocked';
    const head = document.createElement('div');
    head.className = 'id-card-head';
    const titleWrap = document.createElement('div');
    const kicker = document.createElement('div');
    kicker.className = 'id-card-kicker';
    kicker.textContent = 'JAPAN PASSPORT / eMRTD';
    const title = document.createElement('div');
    title.className = 'id-card-title';
    title.textContent = '電子旅券（パスポート）';
    titleWrap.append(kicker, title);
    const pill = document.createElement('span');
    pill.className = 'id-card-pill';
    pill.textContent = data.nationality || 'JPN';
    head.append(titleWrap, pill);

    const grid = document.createElement('div');
    grid.className = 'id-card-grid';
    const photo = document.createElement('div');
    photo.className = 'id-card-photo';
    photo.textContent = '🛂';
    const fields = document.createElement('div');
    fields.className = 'id-card-fields';
    fields.append(
      buildCardField('氏名', data.name, true),
      buildCardField('生年月日 / 性別', `${data.dateOfBirth || '—'} · ${formatSexLabel(data.sex)}`),
      buildCardField('有効期限', data.expiryDate || '—'),
    );
    grid.append(photo, fields);
    card.append(head, grid, buildFooterActions());
    return card;
  }

  function renderWallet() {
    const stage = $('wallet-cards-stage');
    if (!stage) return;
    const unlocked = state.walletCards !== null;
    const hasVault = Boolean(localStorage.getItem(STORAGE_WALLET_VAULT));

    const lockLabel = $('wallet-lock-label');
    const lockBtn = $('btn-wallet-lock-toggle');
    const headerStatus = $('wallet-header-status');
    if (lockLabel) lockLabel.textContent = unlocked ? '🔓 ロック解除中（タブ非表示で自動ロック）' : '🔒 ロック中';
    if (lockBtn) {
      lockBtn.textContent = unlocked ? 'ロック' : 'ロック解除';
      lockBtn.disabled = !hasVault && !unlocked;
    }
    if (headerStatus) {
      headerStatus.textContent = unlocked
        ? '🔓 券面イメージ表示中（鍵・DID非露出）'
        : '🔒 タップして券面イメージを表示';
    }

    stage.innerHTML = '';

    if (!unlocked) {
      if (state.walletIndex.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'wallet-empty';
        empty.innerHTML = '<div style="font-size:2rem;margin-bottom:0.5rem;">🪪</div><strong>ウォレットに証明書がありません</strong><p class="muted small">マイナンバーカード・運転免許証・パスポートの券面データを端末内で暗号化保存し、トーク内で必要な項目だけ選択的開示できます。</p>';
        const addBtn = document.createElement('button');
        addBtn.type = 'button';
        addBtn.className = 'btn primary';
        addBtn.textContent = '＋ 最初の証明書を追加';
        addBtn.addEventListener('click', () => openAddCardModal());
        empty.appendChild(addBtn);
        stage.appendChild(empty);
        return;
      }
      for (const summary of state.walletIndex) {
        stage.appendChild(buildLockedCardElement(summary));
      }
      return;
    }

    const entries = Object.values(CARD_KINDS)
      .filter((k) => Boolean(state.walletCards[k]))
      .map((k) => [k, state.walletCards[k]]);

    if (entries.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'wallet-empty';
      empty.innerHTML = '<div style="font-size:2rem;margin-bottom:0.5rem;">🪪</div><strong>証明書が登録されていません</strong><p class="muted small">「＋ 追加」から評価用の合成カードを追加して券面表示と選択的開示を試せます。</p>';
      const addBtn = document.createElement('button');
      addBtn.type = 'button';
      addBtn.className = 'btn primary';
      addBtn.textContent = '＋ 証明書を追加';
      addBtn.addEventListener('click', () => openAddCardModal());
      empty.appendChild(addBtn);
      stage.appendChild(empty);
      return;
    }

    for (const [kind, cardData] of entries) {
      stage.appendChild(buildUnlockedCardElement(kind, cardData));
    }
  }

  function updateAddCardFieldVisibility() {
    const kind = $('card-kind').value;
    const isMyNumber = kind === CARD_KINDS.MY_NUMBER_CARD;
    const isPassport = kind === CARD_KINDS.PASSPORT;
    $('field-card-address').classList.toggle('hidden', isPassport);
    $('field-card-nationality').classList.toggle('hidden', !isPassport);
    $('field-card-mynumber').classList.toggle('hidden', !isMyNumber);
    $('card-mynumber-input-wrap').classList.toggle('hidden', !isMyNumber || !$('card-include-mynumber').checked);
  }

  function openAddCardModal() {
    state.pendingReturnToDisclosure = null;
    updateAddCardFieldVisibility();
    $('modal-add-card').showModal();
  }

  /** @param {{ preferredKind?: string }} [opts] */
  function openAddCardForDisclosure({ preferredKind = CARD_KINDS.MY_NUMBER_CARD } = {}) {
    state.pendingReturnToDisclosure = {
      requestMsg: state.disclosureContext?.requestMsg || null,
      preferredKind,
    };
    const discDialog = $('modal-disclosure');
    if (discDialog?.open) discDialog.close();
    const kindEl = $('card-kind');
    if (kindEl) kindEl.value = preferredKind;
    const existing = state.walletCards?.[preferredKind];
    if (existing) {
      if ($('card-name')) $('card-name').value = existing.name || '';
      if ($('card-dob')) $('card-dob').value = existing.dateOfBirth || '';
      if ($('card-address')) $('card-address').value = existing.address || '';
      if ($('card-sex') && existing.sex) $('card-sex').value = existing.sex;
      if ($('card-expiry')) $('card-expiry').value = existing.expiryDate || '';
      if ($('card-nationality') && existing.nationality) $('card-nationality').value = existing.nationality;
    }
    updateAddCardFieldVisibility();
    $('modal-add-card').showModal();
  }

  function fillSampleCard() {
    const kind = $('card-kind').value;
    if (kind === CARD_KINDS.MY_NUMBER_CARD) {
      $('card-name').value = '空音 太郎';
      $('card-dob').value = '1992-05-14';
      $('card-address').value = '東京都千代田区霞が関 1-2-3';
      $('card-sex').value = 'M';
      $('card-expiry').value = '2031-05-14';
      $('card-include-mynumber').checked = true;
      $('card-mynumber').value = '123456789012';
    } else if (kind === CARD_KINDS.DRIVING_LICENCE) {
      $('card-name').value = '空音 太郎';
      $('card-dob').value = '1992-05-14';
      $('card-address').value = '東京都千代田区霞が関 1-2-3';
      $('card-sex').value = 'M';
      $('card-expiry').value = '2029-06-14';
    } else {
      $('card-name').value = 'SORANE TARO';
      $('card-dob').value = '1992-05-14';
      $('card-sex').value = 'M';
      $('card-nationality').value = 'JPN';
      $('card-expiry').value = '2033-05-14';
    }
    updateAddCardFieldVisibility();
  }

  async function saveWalletCard(e) {
    e.preventDefault();
    const kind = $('card-kind').value;
    const name = $('card-name').value.trim();
    const dateOfBirth = $('card-dob').value.trim();
    if (!name || !dateOfBirth) throw new Error('氏名と生年月日は必須です');

    const includeNum = kind === CARD_KINDS.MY_NUMBER_CARD && $('card-include-mynumber').checked;
    const rawNum = $('card-mynumber').value.replace(/\D/g, '');
    if (includeNum && rawNum.length !== 12) {
      throw new Error('個人番号は12桁の数字で入力してください');
    }

    let baseCards = state.walletCards ? { ...state.walletCards } : null;
    if (!baseCards && localStorage.getItem(STORAGE_WALLET_VAULT)) {
      baseCards = { ...(await unlockWallet()) };
    }
    baseCards = baseCards || {};

    baseCards[kind] = {
      kind,
      name,
      dateOfBirth,
      address: kind === CARD_KINDS.PASSPORT ? '' : $('card-address').value.trim(),
      sex: $('card-sex').value,
      expiryDate: $('card-expiry').value.trim(),
      nationality: kind === CARD_KINDS.PASSPORT ? ($('card-nationality').value.trim() || 'JPN') : '',
      individualNumber: includeNum ? rawNum : '',
      savedAt: Date.now(),
    };

    const pass = $('card-vault-passphrase').value;
    const returnCtx = state.pendingReturnToDisclosure;
    state.pendingReturnToDisclosure = null;
    await persistWalletCards(baseCards, pass);
    $('card-mynumber').value = '';
    $('modal-add-card').close();
    if (returnCtx && state.activePeer && state.contacts[state.activePeer]) {
      toast(`${cardKindTitle(kind)}を暗号化保存しました。提示画面に戻ります`);
      await openSelectiveDisclosureModal(returnCtx.requestMsg, kind);
      return;
    }
    setWorkspaceMode('wallet');
    toast(`${cardKindTitle(kind)}を暗号化保存しました`);
  }

  async function deleteWalletCard(kind) {
    if (!state.walletCards || !state.walletCards[kind]) return;
    const next = { ...state.walletCards };
    delete next[kind];
    await persistWalletCards(next);
    toast(`${cardKindTitle(kind)}を削除しました`);
  }

  function setDisclosureSource(source) {
    if (!state.disclosureContext) return;
    if (state.disclosureContext.signed && source !== 'dcapi') return;
    state.disclosureContext.source = source === 'dcapi' ? 'dcapi' : 'local';
    const isDc = state.disclosureContext.source === 'dcapi';
    $('btn-disc-src-local').classList.toggle('primary', !isDc);
    $('btn-disc-src-dcapi').classList.toggle('primary', isDc);
    $('disclosure-local-body').classList.toggle('hidden', isDc);
    $('disclosure-dcapi-body').classList.toggle('hidden', !isDc);
    const dcStatus = $('disclosure-dcapi-status');
    if (dcStatus && isDc) {
      const supported = isDigitalCredentialsSupported();
      dcStatus.classList.toggle('warn', !supported);
      dcStatus.textContent = supported
        ? 'OS ウォレットで提示先と項目を確認してください。'
        : 'このブラウザでは Digital Credentials API を利用できません。';
    }
    $('btn-submit-disclosure').textContent = isDc
      ? 'OS / ブラウザウォレットから提示'
      : '選択した項目をE2EE送信';
  }

  function clearDisclosure() {
    state.disclosureContext = null;
    $('disclosure-claims-list')?.replaceChildren();
  }

  function getDisclosureClaims(card) {
    return {
      name: card.name,
      date_of_birth: card.dateOfBirth,
      address: card.address,
      sex: card.sex ? formatSexLabel(card.sex) : '',
      nationality: card.nationality,
      expiry_date: card.expiryDate,
      individual_number: card.individualNumber,
    };
  }

  function renderDisclosureCardClaims() {
    const list = $('disclosure-claims-list');
    const warn = $('disclosure-sensitive-warning');
    list.replaceChildren();
    warn.classList.add('hidden');

    const reqParsed = state.disclosureContext?.requestMsg
      ? parseOid4vpRequestPayload(state.disclosureContext.requestMsg.rawPayload || state.disclosureContext.requestMsg.text)
      : null;
    const requestedKeys = new Set((reqParsed?.claims || []).map((c) => c.key.toLowerCase()));
    const requestedDt = (reqParsed?.docType || '').toLowerCase();
    const preferredKind = requestedDt.includes('18013')
      ? CARD_KINDS.DRIVING_LICENCE
      : CARD_KINDS.MY_NUMBER_CARD;

    const kind = $('disclosure-card-select').value;
    const card = state.walletCards?.[kind];
    if (!card) {
      const box = document.createElement('div');
      box.className = 'disclosure-empty-box';
      const p = document.createElement('p');
      p.className = 'muted small';
      p.textContent = 'ウォレットに証明書がまだ登録されていません。下のボタンから証明書を暗号化保存すると、そのままこの提示画面に戻れます。';
      const cta = document.createElement('button');
      cta.type = 'button';
      cta.className = 'btn primary small-btn';
      cta.textContent = '＋ 証明書を今すぐ登録して提示へ進む';
      cta.addEventListener('click', () => {
        openAddCardForDisclosure({ preferredKind });
      });
      box.append(p, cta);
      list.appendChild(box);
      return;
    }

    const updateWarning = () => {
      const checkedSensitive = Array.from(list.querySelectorAll('input[type="checkbox"]:checked'))
        .some((el) => isSensitiveClaimKey(el.dataset.claimKey));
      warn.classList.toggle('hidden', !checkedSensitive);
    };

    for (const [key, value] of Object.entries(getDisclosureClaims(card))) {
      if (!value || !String(value).trim()) continue;
      if (reqParsed && !requestedKeys.has(key)) continue;
      const sensitive = isSensitiveClaimKey(key);
      const label = document.createElement('label');
      label.className = `disclosure-claim-opt${sensitive ? ' sensitive' : ''}`;

      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.dataset.claimKey = key;
      // Pre-select requested non-sensitive claims, or name/dob by default; keep individual_number opt-in unless explicitly checked
      if (requestedKeys.size > 0) {
        cb.checked = requestedKeys.has(key) && !sensitive;
      } else {
        cb.checked = key === 'name' || key === 'date_of_birth';
      }
      cb.addEventListener('change', updateWarning);

      const textWrap = document.createElement('div');
      textWrap.className = 'flex-1';
      const title = document.createElement('div');
      title.className = 'fw-600';
      title.textContent = `${sensitive ? '⚠ ' : ''}${friendlyClaimLabel(key)}`;
      const preview = document.createElement('div');
      preview.className = 'muted small';
      preview.textContent = sensitive ? '•••• •••• ••••（選択時のみ送信）' : String(value);
      textWrap.append(title, preview);

      label.append(cb, textWrap);
      list.appendChild(label);
    }
    if (reqParsed && !list.children.length) {
      list.textContent = 'このカードに要求された項目がありません。提示元を確認してください。';
    }
    updateWarning();
  }

  async function checkedDisclosureRequest(requestMsg, peer) {
    const req = JSON.parse(requestMsg.rawPayload);
    if (typeof req.dcql_query_json !== 'string' && req.dcql_query) req.dcql_query_json = JSON.stringify(req.dcql_query);
    try {
      validateDcqlPolicy(req.dcql_query_json, false);
    } catch {
      throw new Error('個人番号を含む要求や、提示項目を確認できない要求には対応していません。');
    }
    if (req.protocol !== 'openid4vp-v1-unsigned' || req.signed_request_jwt) {
      await checkChatMdocRequest(req, peer.did, location.origin);
    }
    return req;
  }

  async function openSelectiveDisclosureModal(requestMsg = null, preferredKind = null) {
    if (!state.activePeer) throw new Error('提示先のトークを選択してください');
    const peer = state.contacts[state.activePeer];
    if (!peer) throw new Error('提示先のトークを選択してください');
    const identity = state.identity;
    const req = requestMsg ? await checkedDisclosureRequest(requestMsg, peer) : null;
    const signed = req?.protocol === 'openid4vp-v1-signed';
    if (!signed && state.walletCards === null && localStorage.getItem(STORAGE_WALLET_VAULT)) {
      await unlockWallet();
    }

    if (state.activePeer !== peer.keyHash || state.identity !== identity) {
      throw new Error('提示先を選び直してください');
    }
    state.disclosureContext = { identity, peer, requestMsg, source: 'local', signed };
    $('btn-disc-src-local').disabled = signed;
    $('disclosure-peer-summary').textContent = `提示先　${peer.label || peer.alias}`;
    if (signed) {
      const fields = parseOid4vpRequestPayload(req).claims.map(c => c.label).join('、');
      $('disclosure-peer-summary').textContent += `　依頼者の鍵で要求の署名を確認済み　${fields}`;
      setDisclosureSource('dcapi');
      $('modal-disclosure').showModal();
      return;
    }
    setDisclosureSource('local');
    const select = $('disclosure-card-select');
    select.replaceChildren();
    const available = Object.values(CARD_KINDS).filter((k) => Boolean(state.walletCards?.[k]));
    for (const k of available) {
      select.add(new Option(cardKindTitle(k), k));
    }
    if (preferredKind && available.includes(preferredKind)) {
      select.value = preferredKind;
    } else if (requestMsg) {
      const parsed = parseOid4vpRequestPayload(requestMsg.rawPayload || requestMsg.text);
      const dt = (parsed.docType || '').toLowerCase();
      if (dt.includes('18013') && available.includes(CARD_KINDS.DRIVING_LICENCE)) {
        select.value = CARD_KINDS.DRIVING_LICENCE;
      } else if (dt.includes('mynumber') && available.includes(CARD_KINDS.MY_NUMBER_CARD)) {
        select.value = CARD_KINDS.MY_NUMBER_CARD;
      }
    }
    renderDisclosureCardClaims();
    $('modal-disclosure').showModal();
  }

  async function ensurePeerManifest(peer) {
    if (!peer.manifest) {
      peer.manifest = await fetchManifest(peer.relays, peer.keyHash);
      if (!peer.manifest) {
        throw new Error('Recipient manifest not found at the relay');
      }
      saveState();
    }
    return peer.manifest;
  }

  async function submitSelectiveDisclosure(e) {
    e.preventDefault();
    const context = state.disclosureContext;
    if (!context || !context.identity) return;
    const { identity, peer, requestMsg, source } = context;
    const dialog = $('modal-disclosure');
    const requireSameDisclosure = () => {
      if (!dialog.open || state.disclosureContext !== context || context.source !== source
        || state.identity !== identity || state.activePeer !== peer.keyHash) {
        throw new Error('提示を中止しました。提示先と開示項目を選び直してください');
      }
    };
    requireSameDisclosure();

    const usesDcApi = source === 'dcapi';
    const req = requestMsg ? await checkedDisclosureRequest(requestMsg, peer) : null;
    requireSameDisclosure();
    let disclosedClaims;
    let disclosureSource;
    let rawPayload;
    if (!usesDcApi) {
      const kind = $('disclosure-card-select').value;
      const card = state.walletCards?.[kind];
      if (!card) throw new Error('カードが選択されていません');
      const values = getDisclosureClaims(card);
      const checked = $('disclosure-claims-list').querySelectorAll('input[type="checkbox"]:checked');
      disclosedClaims = Object.fromEntries(Array.from(checked, ({ dataset }) => [dataset.claimKey, values[dataset.claimKey]]));
      if (!Object.keys(disclosedClaims).length) throw new Error('開示する項目を1つ以上選択してください');
      disclosureSource = `${cardKindTitle(kind)} (Webウォレット)`;
      rawPayload = encodeSelectiveDisclosure({
        source: disclosureSource,
        documentKind: kind,
        claims: disclosedClaims,
        requestEnvelopeId: requestMsg?.id,
      });
    }

    const manifest = await ensurePeerManifest(peer);
    requireSameDisclosure();

    if (usesDcApi) {
      if (!isDigitalCredentialsSupported()) {
        throw new Error('このブラウザは Digital Credentials API に未対応です');
      }
      if (!requestMsg?.rawPayload) {
        throw new Error('OS / ブラウザウォレットで提示するには、相手の証明書提示リクエストを開いてください');
      }
      rawPayload = JSON.stringify({
        ...await presentDigitalCredentialBrowser(req),
        in_reply_to: requestMsg.id,
      });
    }

    const kind = usesDcApi ? 'oid4vp.response' : KIND_SELECTIVE_DISCLOSURE;
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: identity.signing.privateJwk,
      senderPublicJwk: identity.signing.publicJwk,
      senderDid: identity.did,
      recipientManifest: manifest,
      docId: crypto.randomUUID(),
      contentType: 'application/json',
      payload: { kind, text: rawPayload },
    });
    requireSameDisclosure();
    const result = await deliverEnvelopeToRelays(manifest, sealed, { mode: 'fallback' });
    if (!result.succeeded.length) throw new Error(result.failed[0]?.error || 'Delivery failed');

    if (requestMsg) requestMsg.fulfilled = true;
    (state.messages[peer.keyHash] ||= []).push({
      id: result.envelopeId,
      dir: 'out',
      kind,
      text: usesDcApi ? '✓ OS / ブラウザウォレットからクレデンシャルを提示しました' : '証明書の選択的開示',
      ...(disclosedClaims ? { disclosedClaims, disclosureSource } : {}),
      rawPayload,
      ts: Date.now(),
    });
    saveState();
    if (state.disclosureContext === context) dialog.close();
    renderChatList();
    renderActiveChat();
    toast(usesDcApi ? 'Digital Credentials API で提示しました' : '選択した項目をE2EE送信しました');
  }

  function syncOid4vpClaimChecksFromInput() {
    const claimNames = new Set(
      ($('req-claims')?.value || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
    );
    const picker = $('req-claims-picker');
    const docType = ($('req-doctype')?.value || '').toLowerCase();
    if (picker) {
      picker.classList.toggle('hidden', docType !== '' && !docType.includes('mynumber'));
    }
    for (const cb of /** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('.req-claim-cb'))) {
      const key = cb.dataset?.reqClaim;
      if (key) cb.checked = claimNames.has(key);
    }
  }

  function syncOid4vpInputFromClaimChecks() {
    const knownKeys = new Set();
    const checkedKeys = [];
    for (const cb of /** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('.req-claim-cb'))) {
      const key = cb.dataset?.reqClaim;
      if (!key) continue;
      knownKeys.add(key);
      if (cb.checked) checkedKeys.push(key);
    }
    const existing = ($('req-claims')?.value || '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s && !knownKeys.has(s.toLowerCase()));
    const merged = [...checkedKeys, ...existing];
    if ($('req-claims')) $('req-claims').value = merged.join(', ');
    syncOid4vpClaimChecksFromInput();
  }

  function applyOid4vpPreset(preset) {
    if (preset === 'id-basic') {
      $('req-doctype').value = 'jp.go.digital.mynumber.1';
      $('req-namespace').value = 'jp.go.digital.mynumber.1';
      $('req-claims').value = 'name, date_of_birth, address';
    } else if (preset === 'mdl') {
      $('req-doctype').value = 'org.iso.18013.5.1.mDL';
      $('req-namespace').value = 'org.iso.18013.5.1';
      $('req-claims').value = 'family_name, given_name, birth_date';
    } else {
      $('req-doctype').value = 'eu.europa.ec.eudi.pid.1';
      $('req-namespace').value = 'eu.europa.ec.eudi.pid.1';
      $('req-claims').value = 'family_name, given_name, birth_date';
    }
    syncOid4vpClaimChecksFromInput();
  }

  function openOid4vpRequest() {
    const peer = state.contacts[state.activePeer];
    if (!peer) return;
    $('oid4vp-request-peer').textContent = `依頼先: ${peer.label || peer.alias}`;
    $('req-error').textContent = '';
    $('req-iaca-root').value = '';
    applyOid4vpPreset('id-basic');
    $('modal-oid4vp-request').showModal();
  }

  function chooseHomeRecipient(requestCredential) {
    const peers = Object.values(state.contacts);
    if (!peers.length) {
      openNewChat();
      return;
    }
    const identity = state.identity;
    const dialog = $('modal-home-recipient');
    const list = $('home-recipient-list');
    list.replaceChildren(...peers.map((peer) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn full';
      button.textContent = `${peer.label || peer.alias} · ${peer.keyHash.slice(0, 10)}`;
      button.addEventListener('click', () => {
        dialog.close();
        if (state.identity !== identity || !state.contacts[peer.keyHash]) return;
        openChat(peer.keyHash);
        if (requestCredential) openOid4vpRequest();
        else $('btn-attach').focus();
      });
      return button;
    }));
    dialog.showModal();
  }

  async function submitOid4vpRequest() {
    const identity = state.identity;
    const peer = state.contacts[state.activePeer];
    const dialog = $('modal-oid4vp-request');
    const stillCurrent = () => dialog.open && state.identity === identity && state.activePeer === peer.keyHash;
    if (!identity || !peer || !stillCurrent()) return;
    const claimNames = $('req-claims').value.split(',').map((s) => s.trim()).filter(Boolean);
    if (!claimNames.length) throw new Error('依頼する項目を選んでください。');
    if (claimNames.some(isIndividualNumberClaim)) throw new Error('Web 版では個人番号を要求できません。');
    let request = buildOid4vpRequestEnvelopePayload({
      docType: $('req-doctype').value.trim(), namespace: $('req-namespace').value.trim(),
      claimNames, clientId: location.origin,
    });
    validateDcqlPolicy(request.dcql_query_json, false);
    const file = $('req-iaca-root').files?.[0];
    let session;
    if (file) {
      if (file.size > 65536) throw new Error('IACA 証明書は64 KiB以内の DER ファイルを指定してください。');
      const signed = await createChatMdocRequest({
        signing: identity.signing, verifierDid: identity.did, holderDid: peer.did, origin: location.origin,
        dcql: request.dcql_query_json, iacaRoot: new Uint8Array(await file.arrayBuffer()),
      });
      request = signed.request;
      session = signed.session;
    }
    const rawPayload = JSON.stringify(request);
    const manifest = await ensurePeerManifest(peer);
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: identity.signing.privateJwk,
      senderPublicJwk: identity.signing.publicJwk,
      senderDid: identity.did,
      recipientManifest: manifest,
      docId: crypto.randomUUID(),
      contentType: 'application/json',
      payload: { kind: 'oid4vp.request', text: rawPayload },
    });
    if (!stillCurrent()) return;
    if (session) {
      // Commit the response key before the peer can receive this request.
      state.mdocSessions = { ...liveMdocSessions(state.mdocSessions), [sealed.envelopeId]: session };
      try {
        await saveState();
      } catch (error) {
        if (state.identity === identity) delete state.mdocSessions[sealed.envelopeId];
        throw error;
      }
      if (!stillCurrent()) return;
    }
    const result = await deliverEnvelopeToRelays(manifest, sealed, { mode: 'fallback' });
    if (!result.succeeded.length) throw new Error(result.failed[0]?.error || 'Delivery failed');
    if (state.identity !== identity) return;

    (state.messages[peer.keyHash] ||= []).push({
      id: result.envelopeId,
      dir: 'out',
      kind: 'oid4vp.request',
      text: '証明書提示リクエスト',
      verificationRequested: Boolean(session),
      rawPayload,
      fulfilled: false,
      ts: Date.now(),
    });
    dialog.close();
    await saveState();
    renderChatList();
    renderActiveChat();
    toast('証明書提示リクエストを送信しました');
  }

  return {
    isDigitalCredentialsSupported,
    updateDcApiStatus,
    persistWalletCards,
    unlockWallet,
    lockWallet,
    renderWallet,
    updateAddCardFieldVisibility,
    openAddCardModal,
    openAddCardForDisclosure,
    fillSampleCard,
    saveWalletCard,
    deleteWalletCard,
    setDisclosureSource,
    clearDisclosure,
    renderDisclosureCardClaims,
    ensurePeerManifest,
    openSelectiveDisclosureModal,
    submitSelectiveDisclosure,
    syncOid4vpClaimChecksFromInput,
    syncOid4vpInputFromClaimChecks,
    applyOid4vpPreset,
    openOid4vpRequest,
    chooseHomeRecipient,
    submitOid4vpRequest,
  };
}
