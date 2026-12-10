// SPDX-License-Identifier: MIT OR Apache-2.0

export const ONLINE_FORMS_PER_PUBLISHER = 64;
export const ONLINE_FORM_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export interface PublishedOnlineForm {
  did: string;
  token: string;
  expiresAt: number;
}

export interface OnlineFormStore {
  put(owner: string, digest: string, form: PublishedOnlineForm, now: number): Promise<boolean>;
  get(owner: string, digest: string, now: number): Promise<PublishedOnlineForm | null>;
}

export function createMemoryOnlineFormStore(): OnlineFormStore {
  const formsByOwner = new Map<string, Map<string, PublishedOnlineForm>>();
  return {
    async put(owner, digest, form, now) {
      const forms = formsByOwner.get(owner) ?? new Map<string, PublishedOnlineForm>();
      for (const [key, value] of forms) {
        if (value.expiresAt <= now) forms.delete(key);
      }
      if (forms.has(digest)) return true;
      if (forms.size >= ONLINE_FORMS_PER_PUBLISHER) return false;
      forms.set(digest, form);
      formsByOwner.set(owner, forms);
      return true;
    },
    async get(owner, digest, now) {
      const forms = formsByOwner.get(owner);
      const form = forms?.get(digest);
      if (!form || form.expiresAt > now) return form ?? null;
      forms?.delete(digest);
      if (!forms?.size) formsByOwner.delete(owner);
      return null;
    },
  };
}
