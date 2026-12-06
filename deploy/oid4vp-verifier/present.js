// SPDX-License-Identifier: MIT OR Apache-2.0
const button = document.querySelector('button');
const status = document.querySelector('[role="status"]');
const id = location.pathname.split('/').at(-1);

async function start() {
  if (!('DigitalCredential' in window)) {
    status.textContent = 'Digital Credentials API is unavailable in this browser.';
    return;
  }
  const request = await fetch(`/request/${id}`, { redirect: 'error' });
  if (!request.ok) throw new Error('Verification request unavailable');
  const digital = await request.json();
  button.disabled = false;
  button.addEventListener('click', async () => {
    button.disabled = true;
    status.textContent = '';
    try {
      const credential = await navigator.credentials.get({ digital });
      if (credential?.protocol !== digital.requests[0].protocol || typeof credential.data?.response !== 'string') {
        throw new Error('Wallet did not return an encrypted response');
      }
      const response = await fetch(`/response/${id}`, {
        method: 'POST', redirect: 'error',
        body: new URLSearchParams({ response: credential.data.response }),
      });
      if (!response.ok) throw new Error('Verification rejected');
      const { redirect_uri: redirect } = await response.json();
      const result = new URL(redirect, location.origin);
      if (result.origin !== location.origin || result.pathname !== `/result/${id}`) {
        throw new Error('Invalid result URL');
      }
      location.replace(result);
    } catch {
      status.textContent = 'Credential verification did not complete.';
      button.disabled = false;
    }
  });
}

start().catch(() => { status.textContent = 'Verification request unavailable.'; });
