// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { runInterorgPocE2e } from '../../scripts/poc-interorg-e2e.mjs';

test('2-organization inter-org PQC file transfer PoC (Rust Relay + Node Relay + CLI + Web/TS + 3-layer receipts & timestamp)', async () => {
  const summary = await runInterorgPocE2e();
  assert.equal(summary.passed, true);
  assert.equal(summary.profile, 'gov-pqc-2027');
  assert.equal(summary.scenarios.cli_to_cli_org_a_to_org_b.all_three_layers_verified, true);
  assert.equal(summary.scenarios.cli_to_cli_org_a_to_org_b.timestamps_verified, true);
  assert.equal(summary.scenarios.cli_to_cli_org_a_to_org_b.tamper_rejected, true);
  assert.equal(summary.scenarios.web_ts_to_cli_watch_org_b_to_org_a.all_three_layers_verified, true);
  assert.equal(summary.scenarios.live_crypto_posture_audit.org_a_rust.classical_ratio, 0);
  assert.equal(summary.scenarios.live_crypto_posture_audit.org_b_node.classical_ratio, 0);
});
