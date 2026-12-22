// SPDX-License-Identifier: MIT OR Apache-2.0

package send_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sorane-dev/send/interop/go/send"
)

func rustBinaryPath(t *testing.T, root, name string) string {
	t.Helper()
	for _, profile := range []string{"debug", "release"} {
		p := filepath.Join(root, "target", profile, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	t.Skipf("Rust binary %q not built under %s/target/{debug,release} (run cargo build -p send-relay-bin -p send-client)", name, root)
	return ""
}

func runRustClient(t *testing.T, bin string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("send-client %v failed: %v\nstderr:\n%s\nstdout:\n%s", args, err, stderr.String(), stdout.String())
	}
	return stdout.Bytes()
}

func startNodeRelay(t *testing.T, root string) (relayBase string) {
	t.Helper()
	port := freePort(t)
	tmpDir := t.TempDir()
	cmd := exec.Command("node", filepath.Join(root, "deploy", "container", "server.mjs"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("PORT=%d", port),
		"DB_PATH="+filepath.Join(tmpDir, "relay.sqlite"),
		"BLOB_DIR="+filepath.Join(tmpDir, "blobs"),
	)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start node relay: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	relayBase = fmt.Sprintf("http://127.0.0.1:%d/api/delivery/v1", port)
	waitRelayReady(t, relayBase, &logs)
	return relayBase
}

func startRustRelay(t *testing.T, root string) (relayBase string) {
	t.Helper()
	bin := rustBinaryPath(t, root, "send-relay-bin")
	port := freePort(t)
	tmpDir := t.TempDir()
	relayBase = fmt.Sprintf("http://127.0.0.1:%d/api/delivery/v1", port)
	cmd := exec.Command(bin)
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("PORT=%d", port),
		"DB_PATH="+filepath.Join(tmpDir, "relay-rs.sqlite"),
		"RELAY_PUBLIC_URL="+relayBase,
	)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start rust relay: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	waitRelayReady(t, relayBase, &logs)
	return relayBase
}

func waitRelayReady(t *testing.T, relayBase string, logs *bytes.Buffer) {
	t.Helper()
	c := send.NewClient(relayBase)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		issuer, err := c.GetReceiptIssuer(ctx)
		cancel()
		if err == nil && strings.HasPrefix(issuer, "did:jwk:") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("relay %s did not become ready in time:\n%s", relayBase, logs.String())
}

// TestTriLang_E2E_NodeRelay_And_RustRelay runs a full 3-language (Rust, Go, TypeScript)
// X-Wing COSE Sign-then-Encrypt v2 + Manifest + Inbox + ACK + 3-layer VC Receipt matrix
// against BOTH the Node.js SQLite Relay and the Rust Axum/SQLite Relay.
func TestTriLang_E2E_NodeRelay_And_RustRelay(t *testing.T) {
	root := repoRoot(t)
	rustClientBin := rustBinaryPath(t, root, "send-client")

	relays := []struct {
		name  string
		start func(t *testing.T, root string) string
	}{
		{name: "NodeSQLiteRelay", start: startNodeRelay},
		{name: "RustAxumSQLiteRelay", start: startRustRelay},
	}

	for _, r := range relays {
		t.Run(r.name, func(t *testing.T) {
			relayBase := r.start(t, root)
			runTriLangMatrix(t, root, rustClientBin, relayBase)
		})
	}
}

func runTriLangMatrix(t *testing.T, root, rustClientBin, relayBase string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	goClient := send.NewClient(relayBase)
	relayIssuerDID, err := goClient.GetReceiptIssuer(ctx)
	if err != nil {
		t.Fatalf("GetReceiptIssuer: %v", err)
	}

	// 1. Provision identities in all 3 languages and publish manifests to the relay.
	// 1a. Rust identity (ES256 signing for Go SDK compat + X-Wing hybrid KEM)
	rustKeyFile := filepath.Join(t.TempDir(), "rust-id.json")
	keygenOut := runRustClient(t, rustClientBin, "keygen", rustKeyFile, "--alg", "es256")
	var rustID struct {
		DID     string `json:"did"`
		KeyHash string `json:"key_hash"`
	}
	if err := json.Unmarshal(keygenOut, &rustID); err != nil {
		t.Fatalf("parse rust keygen: %v", err)
	}
	runRustClient(t, rustClientBin, "manifest", rustKeyFile, relayBase, "1")

	// 1b. Go identity
	goID, err := send.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	goKH, err := goID.KeyHash()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := goClient.PublishManifest(ctx, goID, 1); err != nil {
		t.Fatalf("Go PublishManifest: %v", err)
	}

	// 1c. TypeScript identity (also verifies both Rust's and Go's manifests from the relay)
	tsSetupScript := `
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  verifySignedManifest,
} from './protocol/delivery-envelope.js';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const base = input.relay_base;

// Verify Rust and Go manifests from relay in TS
for (const [label, kh, expectedDid] of [
  ['rust', input.rust_kh, input.rust_did],
  ['go', input.go_kh, input.go_did],
]) {
  const res = await fetch(base + '/manifests/' + kh);
  assert.equal(res.ok, true, 'GET ' + label + ' manifest failed: ' + res.status);
  const m = await res.json();
  await verifySignedManifest(m);
  assert.equal(m.subject_did, expectedDid, label + ' manifest subject_did mismatch');
  assert.equal(await keyHashFromDid(m.subject_did), kh, label + ' key_hash mismatch');
}

const tsSign = await generateSigningKeyPair('ES256');
const tsEnc = await generateEncryptionKeyPair('#enc-ts', 'X-Wing');
const tsKH = await keyHashFromDid(tsSign.did);
const tsManifest = await createSignedManifest({
  rootPrivateJwk: tsSign.privateJwk,
  rootPublicJwk: tsSign.publicJwk,
  seq: 1,
  encryptionKeys: [{ id: tsEnc.id, alg: tsEnc.alg, publicKeyJwk: tsEnc.publicJwk }],
  relays: [{ priority: 1, url: base, provider: 'custom' }],
});
const putRes = await fetch(base + '/manifests/' + tsKH, {
  method: 'PUT',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(tsManifest),
});
assert.equal(putRes.ok, true, 'PUT TS manifest failed: ' + putRes.status);

process.stdout.write(JSON.stringify({
  ts_did: tsSign.did,
  ts_kh: tsKH,
  ts_sign_priv: tsSign.privateJwk,
  ts_sign_pub: tsSign.publicJwk,
  ts_enc_priv: tsEnc.privateJwk,
}));
`
	var tsID struct {
		DID      string         `json:"ts_did"`
		KeyHash  string         `json:"ts_kh"`
		SignPriv map[string]any `json:"ts_sign_priv"`
		SignPub  map[string]any `json:"ts_sign_pub"`
		EncPriv  map[string]any `json:"ts_enc_priv"`
	}
	runNodeScript(t, root, tsSetupScript, map[string]any{
		"relay_base": relayBase,
		"rust_kh":    rustID.KeyHash,
		"rust_did":   rustID.DID,
		"go_kh":      goKH,
		"go_did":     goID.Signing.DID,
	}, &tsID)

	// Verify Rust and TS manifests from Go
	if m, err := goClient.GetManifest(ctx, rustID.KeyHash); err != nil || m.SubjectDID != rustID.DID {
		t.Fatalf("Go GetManifest(Rust): m=%v err=%v", m, err)
	}
	if m, err := goClient.GetManifest(ctx, tsID.KeyHash); err != nil || m.SubjectDID != tsID.DID {
		t.Fatalf("Go GetManifest(TS): m=%v err=%v", m, err)
	}

	// =========================================================================
	// Direction 1: Rust -> Go
	// =========================================================================
	const msgRustToGo = "Hello Go from Rust X-Wing!"
	rustSendOut := runRustClient(t, rustClientBin, "send", rustKeyFile, relayBase, goKH, msgRustToGo)
	var rustToGoRes struct {
		EnvelopeID string `json:"envelope_id"`
	}
	if err := json.Unmarshal(rustSendOut, &rustToGoRes); err != nil {
		t.Fatal(err)
	}
	goItems, err := goClient.FetchInbox(ctx, goID, 0)
	if err != nil {
		t.Fatalf("Go FetchInbox (from Rust): %v", err)
	}
	if len(goItems) != 1 || goItems[0].EnvelopeID != rustToGoRes.EnvelopeID || goItems[0].SenderDID != rustID.DID {
		t.Fatalf("unexpected Rust->Go inbox item: %+v", goItems)
	}
	if !strings.Contains(string(goItems[0].PayloadRaw), msgRustToGo) {
		t.Fatalf("Rust->Go payload mismatch: %s", string(goItems[0].PayloadRaw))
	}
	recVC, err := send.IssueRecipientReceiptCredential(
		goItems[0].EnvelopeID, send.SHA256Hex(goItems[0].PayloadRaw), goItems[0].SenderDID, goID.Signing, time.Now().UnixMilli(),
	)
	if err != nil {
		t.Fatal(err)
	}
	ackRes, err := goClient.AckEnvelopes(ctx, goID, []string{goItems[0].EnvelopeID}, map[string]*send.DeliveryReceiptCredential{
		goItems[0].EnvelopeID: recVC,
	})
	if err != nil || ackRes.Removed != 1 || len(ackRes.DeliveryReceipts) != 1 {
		t.Fatalf("Go AckEnvelopes (from Rust): res=%+v err=%v", ackRes, err)
	}
	if err := send.VerifyReceiptCredential(&ackRes.DeliveryReceipts[0], relayIssuerDID); err != nil {
		t.Fatalf("Go verify relay delivery receipt (Rust->Go): %v", err)
	}

	// =========================================================================
	// Direction 2: Go -> Rust
	// =========================================================================
	const msgGoToRust = "Hello Rust from Go X-Wing!"
	goToRustRes, err := goClient.SendText(ctx, goID, rustID.KeyHash, msgGoToRust)
	if err != nil {
		t.Fatalf("Go SendText(->Rust): %v", err)
	}
	if goToRustRes.SubmissionReceipt == nil {
		t.Fatal("expected SubmissionReceiptCredential on Go->Rust")
	}
	if err := send.VerifyReceiptCredential(goToRustRes.SubmissionReceipt, relayIssuerDID); err != nil {
		t.Fatalf("verify SubmissionReceipt (Go->Rust): %v", err)
	}
	rustInboxBytes := runRustClient(t, rustClientBin, "inbox", rustKeyFile, relayBase)
	var rustInbox []struct {
		EnvelopeID string `json:"envelope_id"`
		SenderDID  string `json:"sender_did"`
		Text       string `json:"text"`
	}
	if err := json.Unmarshal(rustInboxBytes, &rustInbox); err != nil {
		t.Fatalf("parse rust inbox: %v\nraw: %s", err, string(rustInboxBytes))
	}
	if len(rustInbox) != 1 || rustInbox[0].EnvelopeID != goToRustRes.EnvelopeID ||
		rustInbox[0].SenderDID != goID.Signing.DID || rustInbox[0].Text != msgGoToRust {
		t.Fatalf("unexpected Go->Rust inbox: %+v", rustInbox)
	}
	runRustClient(t, rustClientBin, "ack", rustKeyFile, relayBase, rustInbox[0].EnvelopeID)

	// Go fetches the 3-layer receipt chain (Relay Submission + Relay Delivery + Rust Recipient) and verifies all 3!
	rec3, err := goClient.GetReceipts(ctx, goID.Signing, goToRustRes.EnvelopeID)
	if err != nil {
		t.Fatalf("Go GetReceipts(Go->Rust): %v", err)
	}
	if rec3.SubmissionReceipt == nil || rec3.DeliveryReceipt == nil || rec3.RecipientReceipt == nil {
		t.Fatalf("expected all 3 receipt layers for Go->Rust, got %+v", rec3)
	}
	if err := send.VerifyReceiptCredential(rec3.SubmissionReceipt, relayIssuerDID); err != nil {
		t.Fatalf("verify Go->Rust submission receipt: %v", err)
	}
	if err := send.VerifyReceiptCredential(rec3.DeliveryReceipt, relayIssuerDID); err != nil {
		t.Fatalf("verify Go->Rust delivery receipt: %v", err)
	}
	if err := send.VerifyReceiptCredential(rec3.RecipientReceipt, rustID.DID); err != nil {
		t.Fatalf("verify Go->Rust Rust-signed recipient receipt: %v", err)
	}

	// =========================================================================
	// Direction 3: Rust -> TypeScript & Direction 4: TypeScript -> Rust
	// =========================================================================
	const msgRustToTS = "Hello TypeScript from Rust X-Wing!"
	const msgTSToRust = "Hello Rust from TypeScript X-Wing!"
	rustToTSOut := runRustClient(t, rustClientBin, "send", rustKeyFile, relayBase, tsID.KeyHash, msgRustToTS)
	var rustToTSRes struct {
		EnvelopeID string `json:"envelope_id"`
	}
	if err := json.Unmarshal(rustToTSOut, &rustToTSRes); err != nil {
		t.Fatal(err)
	}

	tsRustScript := `
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifySignedManifest,
} from './protocol/delivery-envelope.js';
import {
  buildChallengeHeaders,
  deliverEnvelopeToRelays,
} from './protocol/delivery-client.js';
import {
  issueRecipientReceiptCredential,
  verifyDeliveryReceiptCredential,
} from './protocol/delivery-receipt.js';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const base = input.relay_base;

// 3. TS receives and opens Rust's envelope
const inHdr = await buildChallengeHeaders(input.ts_sign_priv, input.ts_sign_pub, base);
const inRes = await fetch(base + '/inbox', { headers: inHdr });
assert.equal(inRes.ok, true, 'TS inbox failed: ' + inRes.status);
const inJson = await inRes.json();
assert.equal(inJson.items.length, 1);
assert.equal(inJson.items[0].envelope_id, input.rust_to_ts_eid);

const opened = await openDeliveryEnvelope(inJson.items[0].envelope, {
  recipientPrivateJwk: input.ts_enc_priv,
  recipientDid: input.ts_did,
  expectedSenderDid: input.rust_did,
});
assert.equal(opened.payload.text ?? opened.payload.body?.text, input.msg_rust_to_ts);

const recVc = await issueRecipientReceiptCredential({
  envelopeId: inJson.items[0].envelope_id,
  docSha256: '0'.repeat(64),
  senderDid: opened.senderDid,
  recipientPrivateJwk: input.ts_sign_priv,
  recipientPublicJwk: input.ts_sign_pub,
});
const ackHdr = await buildChallengeHeaders(input.ts_sign_priv, input.ts_sign_pub, base);
const ackRes = await fetch(base + '/inbox/ack', {
  method: 'POST',
  headers: { 'content-type': 'application/json', ...ackHdr },
  body: JSON.stringify({
    envelope_ids: [inJson.items[0].envelope_id],
    recipient_receipts: { [inJson.items[0].envelope_id]: recVc },
  }),
});
assert.equal(ackRes.ok, true, 'TS ack failed: ' + ackRes.status);
const ackJson = await ackRes.json();
assert.equal(ackJson.removed, 1);
const verDeliv = await verifyDeliveryReceiptCredential(ackJson.delivery_receipts[0], input.relay_issuer_did);
assert.equal(verDeliv.valid, true, 'TS rejected relay delivery receipt: ' + verDeliv.reason);

// 4. TS seals and sends DeliveryPayload to Rust
const rustManRes = await fetch(base + '/manifests/' + input.rust_kh);
assert.equal(rustManRes.ok, true);
const rustManifest = await rustManRes.json();
await verifySignedManifest(rustManifest);

const sealedToRust = await sealDeliveryEnvelope({
  senderPrivateJwk: input.ts_sign_priv,
  senderPublicJwk: input.ts_sign_pub,
  recipientManifest: rustManifest,
  docId: 'doc-ts-to-rust',
  contentType: 'text/plain; charset=utf-8',
  payload: {
    kind: 'text',
    text: input.msg_ts_to_rust,
  },
});
const delivRes = await deliverEnvelopeToRelays(rustManifest, sealedToRust, {
  binary: true,
  auth: { rootPrivateJwk: input.ts_sign_priv, rootPublicJwk: input.ts_sign_pub },
});
assert.equal(delivRes.succeeded.length, 1);
if (delivRes.succeeded[0].submissionReceipt) {
  const verSub = await verifyDeliveryReceiptCredential(delivRes.succeeded[0].submissionReceipt, input.relay_issuer_did);
  assert.equal(verSub.valid, true, 'TS rejected relay submission receipt: ' + verSub.reason);
}

process.stdout.write(JSON.stringify({ ts_to_rust_eid: sealedToRust.envelopeId }));
`
	var tsToRustOut struct {
		EnvelopeID string `json:"ts_to_rust_eid"`
	}
	runNodeScript(t, root, tsRustScript, map[string]any{
		"relay_base":       relayBase,
		"relay_issuer_did": relayIssuerDID,
		"ts_did":           tsID.DID,
		"ts_sign_priv":     tsID.SignPriv,
		"ts_sign_pub":      tsID.SignPub,
		"ts_enc_priv":      tsID.EncPriv,
		"rust_did":         rustID.DID,
		"rust_kh":          rustID.KeyHash,
		"rust_to_ts_eid":   rustToTSRes.EnvelopeID,
		"msg_rust_to_ts":   msgRustToTS,
		"msg_ts_to_rust":   msgTSToRust,
	}, &tsToRustOut)

	// Rust opens and ACKs TypeScript's envelope
	rustInbox2Bytes := runRustClient(t, rustClientBin, "inbox", rustKeyFile, relayBase)
	var rustInbox2 []struct {
		EnvelopeID string `json:"envelope_id"`
		SenderDID  string `json:"sender_did"`
		Text       string `json:"text"`
	}
	if err := json.Unmarshal(rustInbox2Bytes, &rustInbox2); err != nil {
		t.Fatalf("parse rust inbox 2: %v", err)
	}
	if len(rustInbox2) != 1 || rustInbox2[0].EnvelopeID != tsToRustOut.EnvelopeID ||
		rustInbox2[0].SenderDID != tsID.DID || rustInbox2[0].Text != msgTSToRust {
		t.Fatalf("unexpected TS->Rust inbox: %+v", rustInbox2)
	}
	runRustClient(t, rustClientBin, "ack", rustKeyFile, relayBase, rustInbox2[0].EnvelopeID)

	// =========================================================================
	// Direction 5 & 6: Go <-> TypeScript on this same relay
	// =========================================================================
	const msgGoToTS = "Hello TS from Go on "
	goToTSRes, err := goClient.SendText(ctx, goID, tsID.KeyHash, msgGoToTS+relayBase)
	if err != nil {
		t.Fatalf("Go->TS SendText: %v", err)
	}
	tsGoScript := `
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { openDeliveryEnvelope, sealDeliveryEnvelope } from './protocol/delivery-envelope.js';
import { buildChallengeHeaders, deliverEnvelopeToRelays } from './protocol/delivery-client.js';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const base = input.relay_base;

const hdr = await buildChallengeHeaders(input.ts_sign_priv, input.ts_sign_pub, base);
const res = await fetch(base + '/inbox', { headers: hdr });
assert.equal(res.ok, true);
const json = await res.json();
assert.equal(json.items.length, 1);
const opened = await openDeliveryEnvelope(json.items[0].envelope, {
  recipientPrivateJwk: input.ts_enc_priv,
  recipientDid: input.ts_did,
  expectedSenderDid: input.go_did,
});
assert.equal(opened.payload.text ?? opened.payload.body?.text, input.expected_text);

const ackHdr = await buildChallengeHeaders(input.ts_sign_priv, input.ts_sign_pub, base);
const ackRes = await fetch(base + '/inbox/ack', {
  method: 'POST',
  headers: { 'content-type': 'application/json', ...ackHdr },
  body: JSON.stringify({ envelope_ids: [json.items[0].envelope_id] }),
});
assert.equal(ackRes.ok, true);

const goMan = await (await fetch(base + '/manifests/' + input.go_kh)).json();
const sealed = await sealDeliveryEnvelope({
  senderPrivateJwk: input.ts_sign_priv,
  senderPublicJwk: input.ts_sign_pub,
  recipientManifest: goMan,
  docId: 'doc-ts-to-go',
  contentType: 'text/plain; charset=utf-8',
  payload: { kind: 'text', text: 'Hello Go from TS!' },
});
const deliv = await deliverEnvelopeToRelays(goMan, sealed, {
  binary: false,
  auth: { rootPrivateJwk: input.ts_sign_priv, rootPublicJwk: input.ts_sign_pub },
});
assert.equal(deliv.succeeded.length, 1);
process.stdout.write(JSON.stringify({ eid: sealed.envelopeId }));
`
	var tsToGoOut struct {
		EID string `json:"eid"`
	}
	runNodeScript(t, root, tsGoScript, map[string]any{
		"relay_base":    relayBase,
		"ts_did":        tsID.DID,
		"ts_sign_priv":  tsID.SignPriv,
		"ts_sign_pub":   tsID.SignPub,
		"ts_enc_priv":   tsID.EncPriv,
		"go_did":        goID.Signing.DID,
		"go_kh":         goKH,
		"expected_text": msgGoToTS + relayBase,
	}, &tsToGoOut)

	goItems2, err := goClient.FetchInbox(ctx, goID, 0)
	if err != nil {
		t.Fatalf("Go FetchInbox (from TS): %v", err)
	}
	if len(goItems2) != 1 || goItems2[0].EnvelopeID != tsToGoOut.EID || goItems2[0].SenderDID != tsID.DID {
		t.Fatalf("unexpected TS->Go inbox: %+v", goItems2)
	}
	if _, err := goClient.AckEnvelopes(ctx, goID, []string{goItems2[0].EnvelopeID}, nil); err != nil {
		t.Fatalf("Go ack (from TS): %v", err)
	}
	_ = goToTSRes
}
