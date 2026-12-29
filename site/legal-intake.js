// SPDX-License-Identifier: MIT OR Apache-2.0
import { publicJwkFromDidJwk } from '/app/protocol/delivery-envelope.js';
import { loadLegalIntake, parseLegalIntakeConfig } from '/app/protocol/legal-intake.js';
import { prepareSpotResponseV2, submitSpotResponseV2 } from '/app/protocol/spot-intake.js';

const form = /** @type {HTMLFormElement} */ (document.getElementById('legal-intake-form'));
const status = document.getElementById('legal-intake-status');
const retry = document.getElementById('legal-intake-retry');
const receipt = document.getElementById('legal-intake-receipt');
const send = /** @type {HTMLButtonElement} */ (form.querySelector('button[type=submit]'));
const reply = /** @type {HTMLInputElement} */ (form.elements.namedItem('reply'));
const messages = JSON.parse(form.dataset.messages);
let pending;

async function start() {
  status.textContent = messages.loading;
  const config = parseLegalIntakeConfig(JSON.parse(form.dataset.config));
  const intake = await loadLegalIntake(config);
  status.textContent = '';
  form.hidden = false;

  async function deliver() {
    retry.hidden = true;
    status.textContent = messages.sending;
    try {
      const result = await submitSpotResponseV2(intake, pending, (url, init) =>
        fetch(url, { ...init, redirect: 'error', credentials: 'omit' }));
      pending = undefined;
      receipt.querySelector('code').textContent = result.envelopeId;
      receipt.hidden = false;
      status.textContent = messages.success;
    } catch {
      retry.hidden = false;
      retry.focus();
      status.textContent = messages.failedSend;
    }
  }

  reply.addEventListener('input', () => reply.setCustomValidity(''));
  retry.addEventListener('click', deliver);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (send.disabled || pending) return;
    const input = new FormData(form);
    const did = String(input.get('reply') ?? '').trim();
    if (did) {
      try {
        publicJwkFromDidJwk(did);
      } catch {
        reply.setCustomValidity(messages.badReply);
        reply.reportValidity();
        return;
      }
    }
    const values = Object.fromEntries(['kind', 'requester', 'reference', 'details']
      .map((key) => [key, String(input.get(key) ?? '').trim()]));
    send.disabled = true;
    status.textContent = messages.sending;
    try {
      const response = await prepareSpotResponseV2(intake, values, did ? { replyTarget: { did } } : {});
      pending = response.envelope;
    } catch {
      send.disabled = false;
      status.textContent = messages.badInput;
      return;
    }
    form.reset();
    form.hidden = true;
    await deliver();
  });
}

start().catch(() => { status.textContent = messages.failedLoad; });
