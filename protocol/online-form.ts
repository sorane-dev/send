// SPDX-License-Identifier: MIT OR Apache-2.0
import { buildChallengeHeaders, type FetchLike } from './delivery-client.js';
import { keyHashFromDid, type DeliverySigningPrivateJwk, type DeliverySigningPublicJwk } from './delivery-envelope.js';
import { openSignedSpotFormV2 } from './spot-intake.js';

import { makeOnlineFormId, ONLINE_FORM_TOKEN_MAX_BYTES, onlineFormDigest, parseOnlineFormId } from './online-form-link.js';
export { ONLINE_FORM_PAGE, parseOnlineFormId } from './online-form-link.js';

export async function publishOnlineForm(
  base: string,
  token: string,
  signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk },
  owner: string,
  fetchImpl: FetchLike = fetch,
): Promise<string> {
  if (token.length > ONLINE_FORM_TOKEN_MAX_BYTES) throw new Error('フォームの案内や項目が長すぎます。');
  const id = await makeOnlineFormId(owner, token);
  const auth = await buildChallengeHeaders(signing.privateJwk, signing.publicJwk, base, fetchImpl);
  const response = await fetchImpl(`${base}/forms/${id}`, {
    method: 'PUT',
    headers: { ...auth, 'content-type': 'text/plain; charset=utf-8' },
    body: token,
    redirect: 'error',
  });
  if (!response.ok) throw new Error(`回答リンクを発行できませんでした（HTTP ${response.status}）。`);
  await response.body?.cancel();
  return id;
}

export async function getOnlineFormLinkStatus(base: string, id: string, fetchImpl: FetchLike = fetch) {
  if (!parseOnlineFormId(id)) throw new Error('回答リンクの形式が正しくありません。');
  const response = await fetchImpl(`${base}/forms/${id}`, { redirect: 'error' });
  if (!response.ok) {
    await response.body?.cancel();
    if (response.status === 404) return { status: 'missing' } as const;
    throw new Error(`回答リンクを確認できませんでした（HTTP ${response.status}）。`);
  }
  const { expires_at } = await response.json() as { expires_at?: unknown };
  // Older relays return the form without expiration metadata.
  const expiresAt = typeof expires_at === 'number' && Number.isSafeInteger(expires_at)
    && expires_at > 0 && Number.isFinite(new Date(expires_at).getTime()) ? expires_at : null;
  return { status: 'available', expiresAt } as const;
}

export async function loadOnlineForm(base: string, id: string, fetchImpl: FetchLike = fetch) {
  const target = parseOnlineFormId(id);
  if (!target) throw new Error('回答リンクの形式が正しくありません。');
  const response = await fetchImpl(`${base}/forms/${id}`, { redirect: 'error' });
  if (!response.ok) throw new Error('回答リンクが見つからないか、期限が切れています。');
  const record = await response.json() as { did?: unknown; token?: unknown };
  if (typeof record.did !== 'string' || typeof record.token !== 'string' || record.token.length > ONLINE_FORM_TOKEN_MAX_BYTES
    || await keyHashFromDid(record.did) !== target.owner || await onlineFormDigest(record.token) !== target.digest) {
    throw new Error('回答リンクとフォームの署名情報が一致しません。');
  }
  const openForm = await openSignedSpotFormV2(record.token, record.did, fetchImpl);
  if (openForm.form.relay !== base || !openForm.form.procedure) throw new Error('この回答リンクを開けません。');
  return openForm;
}
