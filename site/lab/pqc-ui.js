// SPDX-License-Identifier: MIT OR Apache-2.0
// Post-Quantum Cryptography (PQC) readiness audit and one-click identity migration UI.

import {
  assessManifestPqcReadiness,
  migrateIdentityToPqc,
} from '../app/protocol/pqc-migration.js';

export function initPqcUi({
  $,
  state,
  toast,
  saveState,
  renderShell,
  getRelayApiBase,
  defaultRelayUrl,
  verifyPrincipalPresenceIfPasskeyProtected,
  ensureUnlockedPrivateKeys,
}) {
  function renderReadiness() {
    const summaryEl = $('pqc-readiness-summary');
    const risksEl = $('pqc-readiness-risks');
    const migrateBtn = $('btn-pqc-migrate');
    if (!summaryEl || !risksEl) return;

    const manifest = state.identity?.manifest;
    if (!manifest) {
      summaryEl.textContent = 'No signed manifest loaded yet.';
      risksEl.textContent = '';
      if (migrateBtn) migrateBtn.disabled = true;
      return;
    }

    const report = assessManifestPqcReadiness(manifest);
    summaryEl.textContent = `Grade ${report.grade} (${report.score}/100) · Root: ${report.root_signing_alg} · X-Wing: ${report.has_pqc_encryption ? 'Active' : 'Missing'} · Enforce PQC: ${report.require_pqc_encryption ? 'Yes' : 'No'}`;

    risksEl.textContent = '';
    const items = report.risks.length > 0 ? report.risks : ['No PQC readiness gaps detected.'];
    for (const line of items) {
      const li = document.createElement('li');
      li.textContent = line;
      risksEl.appendChild(li);
    }

    if (migrateBtn) {
      migrateBtn.disabled = report.root_signing_pqc && report.has_pqc_encryption && report.require_pqc_encryption;
    }
  }

  async function runMigration() {
    if (!state.identity?.manifest) {
      toast('Create or restore an identity first.', 'err');
      return;
    }
    await verifyPrincipalPresenceIfPasskeyProtected();
    ensureUnlockedPrivateKeys();

    const algSelect = $('pqc-target-alg');
    const keepFallbackEl = $('pqc-keep-classical-fallback');
    const targetSigningAlg = algSelect?.value || 'ML-DSA-65';
    const keepClassicalFallbackEncKey = Boolean(keepFallbackEl?.checked);

    const oldKeyHash = state.identity.keyHash;
    const migrated = await migrateIdentityToPqc({
      oldPrivateJwk: state.identity.signing.privateJwk,
      oldPublicJwk: state.identity.signing.publicJwk,
      currentManifest: state.identity.manifest,
      targetSigningAlg,
      keepClassicalFallbackEncKey,
      requirePqcEncryption: true,
    });

    const relayUrl = $('settings-relay-url')?.value?.trim() || state.identity.relayUrl || defaultRelayUrl;
    const apiBase = getRelayApiBase(relayUrl);
    let published = false;
    try {
      const res = await fetch(`${apiBase}/manifests/${oldKeyHash}/succeed`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          cert: migrated.successionCert,
          new_manifest: migrated.newManifest,
        }),
      });
      published = res.ok;
    } catch {
      published = false;
    }

    state.identity = {
      ...state.identity,
      did: migrated.newDid,
      keyHash: migrated.newKeyHash,
      signing: migrated.newSigning,
      encryption: migrated.newEncryption,
      manifest: migrated.newManifest,
      relayUrl,
      successionHistory: [
        ...(Array.isArray(state.identity.successionHistory) ? state.identity.successionHistory : []),
        migrated.successionCert,
      ],
    };

    await saveState();
    renderShell();
    renderReadiness();
    toast(
      published
        ? `Migrated root identity to ${targetSigningAlg} + X-Wing and published succession cert.`
        : `Migrated locally to ${targetSigningAlg} + X-Wing (offline; republish when online).`,
    );
  }

  $('btn-pqc-audit')?.addEventListener('click', () => {
    renderReadiness();
    toast('PQC readiness audit refreshed');
  });
  $('btn-pqc-migrate')?.addEventListener('click', async () => {
    const btn = $('btn-pqc-migrate');
    if (btn) btn.disabled = true;
    try {
      await runMigration();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), 'err');
      renderReadiness();
    }
  });

  return { refresh: renderReadiness };
}
