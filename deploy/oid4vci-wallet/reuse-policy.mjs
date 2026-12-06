// SPDX-License-Identifier: MIT OR Apache-2.0
// ETSI TS 119 472-3 V1.1.1, 4.2.4. Select the first supported method.
export function parseCredentialReusePolicy(value) {
  if (value === undefined) return undefined;
  if (value?.id !== 'arf_annex_ii' || !Array.isArray(value.options) || value.options.length !== 1) {
    throw new Error('Unsupported credential reuse policy');
  }
  const options = value.options[0];
  if (!Array.isArray(options?.details) || !options.details.every((method) => typeof method === 'string')) {
    throw new Error('Invalid credential reuse policy details');
  }
  const normalize = (method) => method.replaceAll('-', '_');
  const method = options.details.map(normalize).find((entry) => entry === 'once_only' || entry === 'limited_time');
  if (method === 'once_only') {
    const advertised = options.batch_size;
    // The issuer sets a maximum. Bound local proof generation and vault record size.
    const batchSize = Math.min(advertised, 32);
    const renewBelow = options.reissue_trigger_unused;
    if (!Number.isSafeInteger(advertised) || advertised < 2 || !Number.isSafeInteger(renewBelow) ||
        renewBelow < 0 || renewBelow >= batchSize) throw new Error('Invalid usable once-only batch or renewal threshold');
    return { method, batchSize, renewBelow };
  }
  if (method === 'limited_time') {
    const renewBefore = options.reissue_trigger_lifetime_left;
    if (!Number.isSafeInteger(renewBefore) || renewBefore < 0) throw new Error('Invalid limited-time renewal threshold');
    return { method, batchSize: 1, renewBefore };
  }
  throw new Error('No supported credential reuse method');
}
