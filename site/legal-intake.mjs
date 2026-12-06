// SPDX-License-Identifier: MIT OR Apache-2.0
import { LEGAL_REQUEST_TYPES } from '../protocol/legal-intake.js';

const copy = {
  ja: {
    heading: '法務フォーム',
    intro: '開示・保全要請、権利侵害、個人データに関する請求を送れます。入力内容はブラウザーで暗号化し、法務担当者のsoraneSend受信箱に届けます。',
    unavailable: '現在、フォームからの送信を受け付けていません。',
    jsRequired: 'フォームの送信にはJavaScriptを有効にしてください。',
    loading: '法務窓口の宛先を確認しています…',
    failedLoad: '法務窓口の宛先を確認できませんでした。時間をおいてページを開き直してください。',
    choose: '選択してください',
    categories: ['法的な開示・保全要請', '著作権侵害・異議申立て', '個人データに関する請求', '不正利用・その他の権利侵害', 'その他'],
    category: '用件',
    requester: '氏名または組織名（任意）',
    reference: '事件番号・配送ID（任意）',
    details: '要請・報告の内容',
    detailsHelp: '対象、法的根拠、期限がある場合はその詳細を記入してください。資料の送付方法は返信でご案内します。',
    reply: '返信先のsoraneSend DID（任意）',
    replyHelp: '返信が必要な場合は、公開済みのsoraneSendの宛先DIDを入力してください。',
    badReply: '返信先は有効なsoraneSendの宛先DIDを入力してください。',
    sending: '暗号化して送信しています…',
    badInput: '入力内容を確認してください。改行や記号を含め、全体の量を減らすと送信できる場合があります。',
    retry: '再送する',
    failedSend: 'リレーの受け付けを確認できませんでした。このページから同じ内容を再送できます。',
    success: 'リレーが受け付けました。法務担当者による受理・回答はこれからです。送信控えのIDを保存してください。',
    send: '暗号化して送る',
  },
  en: {
    heading: 'Legal request form',
    intro: 'Send disclosure or preservation requests, rights complaints, and personal data requests. Your browser encrypts the form and delivers it to the legal team’s soraneSend inbox.',
    unavailable: 'The form is currently closed to submissions.',
    jsRequired: 'Enable JavaScript to use this form.',
    loading: 'Verifying the legal team’s recipient…',
    failedLoad: 'Could not verify the legal team’s recipient. Please reopen the page later.',
    choose: 'Choose a request type',
    categories: ['Legal disclosure or preservation', 'Copyright notice or counter-notice', 'Personal data request', 'Abuse or other rights complaint', 'Other'],
    category: 'Request type',
    requester: 'Name or organization (optional)',
    reference: 'Case reference or delivery ID (optional)',
    details: 'Request details',
    detailsHelp: 'Include the target, legal basis, and any deadline, if applicable. The legal team can reply with instructions for submitting documents.',
    reply: 'soraneSend DID for replies (optional)',
    replyHelp: 'If you need a reply, enter your published soraneSend recipient DID.',
    badReply: 'Enter a valid soraneSend recipient DID for replies.',
    sending: 'Encrypting and sending…',
    badInput: 'Check the form values. You may need to shorten your request.',
    retry: 'Retry delivery',
    failedSend: 'Relay acceptance could not be confirmed. You can retry the same submission from this page.',
    success: 'The relay accepted your submission. The legal team will review it separately. Keep the delivery ID for your records.',
    send: 'Encrypt and send',
  },
};

export function legalIntakeSection(locale, config, escape) {
  const t = copy[locale];
  const messages = Object.fromEntries(['loading', 'failedLoad', 'badReply', 'sending', 'badInput', 'failedSend', 'success']
    .map((key) => [key, t[key]]));
  return `
    <section class="operation legal-intake" id="legal-intake" aria-labelledby="legal-intake-title">
      <h2 id="legal-intake-title">${t.heading}</h2>
      <p>${t.intro}</p>
      <p id="legal-intake-status" role="status" aria-live="polite">${config ? t.jsRequired : t.unavailable}</p>
      ${config ? `
      <form id="legal-intake-form" method="post" autocomplete="off" hidden
        data-config="${escape(JSON.stringify(config))}" data-messages="${escape(JSON.stringify(messages))}">
        <label>${t.category}
          <select name="kind" required>
            <option value="">${t.choose}</option>
            ${LEGAL_REQUEST_TYPES.map((kind, index) => `<option value="${kind}">${t.categories[index]}</option>`).join('')}
          </select>
        </label>
        <label>${t.requester}<input name="requester" maxlength="160"></label>
        <label>${t.reference}<input name="reference" maxlength="160"></label>
        <label>${t.details}
          <textarea name="details" rows="7" required maxlength="1700" aria-describedby="legal-details-help"></textarea>
        </label>
        <p id="legal-details-help">${t.detailsHelp}</p>
        <label>${t.reply}
          <input name="reply" maxlength="4096" autocapitalize="off" spellcheck="false" aria-describedby="legal-reply-help">
        </label>
        <p id="legal-reply-help">${t.replyHelp}</p>
        <button class="button" type="submit">${t.send}</button>
      </form>
      <button class="button" id="legal-intake-retry" type="button" hidden>${t.retry}</button>
      <p id="legal-intake-receipt" hidden><code></code></p>
      <script type="module" src="/assets/legal-intake.js"></script>` : ''}
    </section>`;
}
