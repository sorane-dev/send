// SPDX-License-Identifier: MIT OR Apache-2.0

package send_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sorane-dev/send/interop/go/send"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "protocol", "delivery-envelope.js")); err != nil {
		t.Skipf("TypeScript build outputs not present at %s (run npm run build): %v", root, err)
	}
	return root
}

func runNodeScript(t *testing.T, root, script string, stdinJSON any, out any) {
	t.Helper()
	inBytes, err := json.Marshal(stdinJSON)
	if err != nil {
		t.Fatalf("marshal node stdin: %v", err)
	}
	cmd := exec.Command("node", "--input-type=module", "-e", script)
	cmd.Dir = root
	cmd.Stdin = bytes.NewReader(inBytes)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("node script failed: %v\nstderr:\n%s\nstdout:\n%s", err, stderr.String(), stdout.String())
	}
	if out != nil {
		dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
		dec.UseNumber()
		if err := dec.Decode(out); err != nil {
			t.Fatalf("decode node stdout: %v\nraw:\n%s", err, stdout.String())
		}
	}
}

func TestCrossLang_TS_Go_XWingSeedAndKEM(t *testing.T) {
	root := repoRoot(t)

	// Deterministic 32-byte X-Wing seed.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i*7 + 3)
	}
	goKey, err := send.NewXWingPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewXWingPrivateKeyFromSeed: %v", err)
	}
	defer goKey.Zeroize()

	// Encapsulate from Go side against Go public key (TS will decapsulate with the same seed).
	goCT, goSSForTS, err := send.XWingEncapsulate(goKey.PublicKey())
	if err != nil {
		t.Fatalf("XWingEncapsulate: %v", err)
	}

	script := `
import fs from 'node:fs';
import { ml_kem768_x25519 } from './protocol/vendor/xwing.mjs';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const seed = Buffer.from(input.seed_hex, 'hex');
const goPub = Buffer.from(input.go_pub_hex, 'hex');
const goCt = Buffer.from(input.go_ct_hex, 'hex');

const tsKey = ml_kem768_x25519.keygen(seed);
const tsPubHex = Buffer.from(tsKey.publicKey).toString('hex');
const tsDecapSS = ml_kem768_x25519.decapsulate(goCt, seed);
const tsEncap = ml_kem768_x25519.encapsulate(goPub);

process.stdout.write(JSON.stringify({
  ts_pub_hex: tsPubHex,
  ts_decap_ss_hex: Buffer.from(tsDecapSS).toString('hex'),
  ts_ct_hex: Buffer.from(tsEncap.cipherText).toString('hex'),
  ts_encap_ss_hex: Buffer.from(tsEncap.sharedSecret).toString('hex'),
}));
`
	var resp struct {
		TSPubHex     string `json:"ts_pub_hex"`
		TSDecapSSHex string `json:"ts_decap_ss_hex"`
		TSCTHex      string `json:"ts_ct_hex"`
		TSEncapSSHex string `json:"ts_encap_ss_hex"`
	}
	runNodeScript(t, root, script, map[string]string{
		"seed_hex":   hex.EncodeToString(seed),
		"go_pub_hex": hex.EncodeToString(goKey.PublicKey()),
		"go_ct_hex":  hex.EncodeToString(goCT),
	}, &resp)

	if resp.TSPubHex != hex.EncodeToString(goKey.PublicKey()) {
		t.Fatalf("X-Wing public key mismatch for identical 32-byte seed!\ngo=%s...\nts=%s...",
			hex.EncodeToString(goKey.PublicKey())[:64], resp.TSPubHex[:64])
	}
	if resp.TSDecapSSHex != hex.EncodeToString(goSSForTS) {
		t.Fatalf("Go->TS X-Wing shared secret mismatch: go=%s ts=%s", hex.EncodeToString(goSSForTS), resp.TSDecapSSHex)
	}
	tsCT, err := hex.DecodeString(resp.TSCTHex)
	if err != nil {
		t.Fatal(err)
	}
	goDecapSS, err := goKey.Decapsulate(tsCT)
	if err != nil {
		t.Fatalf("Go Decapsulate(TS ciphertext): %v", err)
	}
	if hex.EncodeToString(goDecapSS) != resp.TSEncapSSHex {
		t.Fatalf("TS->Go X-Wing shared secret mismatch: go=%s ts=%s", hex.EncodeToString(goDecapSS), resp.TSEncapSSHex)
	}
}

func TestCrossLang_TS_Go_ManifestEnvelopeReceiptBlob(t *testing.T) {
	root := repoRoot(t)
	const now int64 = 1_800_000_000

	goSender, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	goSenderKH, err := goSender.KeyHash()
	if err != nil {
		t.Fatal(err)
	}
	goRecSign, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	goRecXWing, err := send.GenerateXWingEncryptionKey("#enc-xwing-go")
	if err != nil {
		t.Fatal(err)
	}
	goRecP256, err := send.GenerateP256EncryptionKey("#enc-p256-go")
	if err != nil {
		t.Fatal(err)
	}

	xwEntry, _ := goRecXWing.ManifestEntry()
	p256Entry, _ := goRecP256.ManifestEntry()

	goManifestXWing, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     goRecSign.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{xwEntry, p256Entry},
		Relays:         []send.RelayEndpoint{{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"}},
	}, goRecSign)
	if err != nil {
		t.Fatal(err)
	}
	goManifestP256, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     goRecSign.DID,
		Seq:            2,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{p256Entry},
		Relays:         []send.RelayEndpoint{{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"}},
	}, goRecSign)
	if err != nil {
		t.Fatal(err)
	}

	const docSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	goSealedXWing, err := send.SealDeliveryEnvelope(send.SealEnvelopeRequest{
		Sender:            goSender,
		RecipientManifest: goManifestXWing,
		DocID:             "doc-interop-xwing",
		ContentType:       "application/json",
		Payload:           map[string]any{"from": "go", "alg": "X-Wing", "msg": "こんにちは Sorane Send!"},
		DocSHA256:         docSHA,
		NowSec:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	goSealedP256, err := send.SealDeliveryEnvelope(send.SealEnvelopeRequest{
		Sender:            goSender,
		RecipientManifest: goManifestP256,
		DocID:             "doc-interop-p256",
		ContentType:       "application/json",
		Payload:           map[string]any{"from": "go", "alg": "ECDH-ES+HKDF-256"},
		NowSec:            now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Go -> TS chunked blob (3 chunks)
	plainBlob := bytes.Repeat([]byte("Sorane-Send-Interop-Chunk-"), 4000) // ~104 KB
	enc, err := send.NewChunkEncryptor("doc-blob-go", 32*1024)
	if err != nil {
		t.Fatal(err)
	}
	var goBlobChunksB64 []string
	for off := 0; off < len(plainBlob); off += 32 * 1024 {
		end := min(off+32*1024, len(plainBlob))
		c, err := enc.EncryptChunk(plainBlob[off:end], end == len(plainBlob))
		if err != nil {
			t.Fatal(err)
		}
		goBlobChunksB64 = append(goBlobChunksB64, base64.StdEncoding.EncodeToString(c))
	}
	goBlobRef := enc.Finish("sample.bin", "application/octet-stream")

	// Go -> TS W3C VC receipt
	goReceipt, err := send.IssueRecipientReceiptCredential(
		goSealedXWing.EnvelopeID,
		docSHA,
		goSender.DID,
		goRecSign,
		now*1000,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Go -> TS KeySuccessionCert
	goSucc, err := send.SignKeySuccession(goSender, goRecSign, now)
	if err != nil {
		t.Fatal(err)
	}

	script := `
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {
  createSignedManifest,
  createKeySuccessionCert,
  decryptBlobChunks,
  encryptBlobChunks,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifyKeySuccessionCert,
  verifySignedManifest,
} from './protocol/delivery-envelope.js';
import {
  issueRecipientReceiptCredential,
  verifyDeliveryReceiptCredential,
} from './protocol/delivery-receipt.js';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const now = input.now;

// 1. Verify Go's key_hash matches TS computation
const tsComputedKH = await keyHashFromDid(input.go_sender_did);
assert.equal(tsComputedKH, input.go_sender_key_hash, 'key_hash mismatch between Go and TS');

// 2. Verify Go's signed manifests (X-Wing + P-256)
await verifySignedManifest(input.go_manifest_xwing, now);
await verifySignedManifest(input.go_manifest_p256, now);

// 3. Verify Go's KeySuccessionCert
await verifyKeySuccessionCert(input.go_succession, input.go_sender_did, input.go_rec_did);

// 4. Open Go's X-Wing envelope in TS (and confirm P-256 cannot open it)
const openedXW = await openDeliveryEnvelope(input.go_sealed_xwing, {
  recipientPrivateJwk: input.go_rec_xwing_priv,
  recipientDid: input.go_rec_did,
  docSha256: input.doc_sha256,
  now,
});
assert.equal(openedXW.payload.from, 'go');
assert.equal(openedXW.payload.alg, 'X-Wing');
assert.equal(openedXW.payload.msg, 'こんにちは Sorane Send!');

await assert.rejects(() => openDeliveryEnvelope(input.go_sealed_xwing, {
  recipientPrivateJwk: input.go_rec_p256_priv,
  recipientDid: input.go_rec_did,
  docSha256: input.doc_sha256,
  now,
}));

// 5. Open Go's P-256 fallback envelope in TS
const openedP256 = await openDeliveryEnvelope(input.go_sealed_p256, {
  recipientPrivateJwk: input.go_rec_p256_priv,
  recipientDid: input.go_rec_did,
  now,
});
assert.equal(openedP256.payload.alg, 'ECDH-ES+HKDF-256');

// 6. Decrypt Go's chunked blob in TS
const encChunks = input.go_blob_chunks_b64.map((b) => new Uint8Array(Buffer.from(b, 'base64')));
const decParts = [];
for await (const p of decryptBlobChunks(encChunks, input.go_blob_ref, 'doc-blob-go')) {
  decParts.push(Buffer.from(p));
}
const recoveredBlob = Buffer.concat(decParts);
assert.equal(recoveredBlob.toString('base64'), input.go_plain_blob_b64);

// 7. Verify Go's W3C VC receipt in TS
const verRec = await verifyDeliveryReceiptCredential(input.go_receipt, input.go_rec_did);
assert.equal(verRec.valid, true, 'TS rejected Go VC receipt: ' + verRec.reason);

// === Reverse direction: TS -> Go ===
const tsSender = await generateSigningKeyPair('ES256');
const tsRec = await generateSigningKeyPair('ES256');
const tsRecXWing = await generateEncryptionKeyPair('#enc-xwing-ts', 'X-Wing');
const tsRecP256 = await generateEncryptionKeyPair('#enc-p256-ts', 'ECDH-ES+HKDF-256');

const tsManifestXWing = await createSignedManifest({
  rootPrivateJwk: tsRec.privateJwk,
  rootPublicJwk: tsRec.publicJwk,
  seq: 7,
  encryptionKeys: [
    { id: tsRecXWing.id, alg: tsRecXWing.alg, publicKeyJwk: tsRecXWing.publicJwk },
    { id: tsRecP256.id, alg: tsRecP256.alg, publicKeyJwk: tsRecP256.publicJwk },
  ],
  relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'custom' }],
  now,
});
const tsManifestP256 = await createSignedManifest({
  rootPrivateJwk: tsRec.privateJwk,
  rootPublicJwk: tsRec.publicJwk,
  seq: 8,
  encryptionKeys: [
    { id: tsRecP256.id, alg: tsRecP256.alg, publicKeyJwk: tsRecP256.publicJwk },
  ],
  relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'custom' }],
  now,
});

const tsSealedXWing = await sealDeliveryEnvelope({
  senderPrivateJwk: tsSender.privateJwk,
  senderPublicJwk: tsSender.publicJwk,
  recipientManifest: input.go_manifest_xwing,
  docId: 'doc-ts-to-go-xwing',
  contentType: 'application/json',
  payload: { from: 'typescript', alg: 'X-Wing', note: '相互運用テスト OK' },
  docSha256: input.doc_sha256,
  now,
});
const tsSealedP256 = await sealDeliveryEnvelope({
  senderPrivateJwk: tsSender.privateJwk,
  senderPublicJwk: tsSender.publicJwk,
  recipientManifest: input.go_manifest_p256,
  docId: 'doc-ts-to-go-p256',
  contentType: 'application/json',
  payload: { from: 'typescript', alg: 'ECDH-ES+HKDF-256' },
  now,
});

const tsPlain = Buffer.from('TS-to-Go-Chunked-Payload-'.repeat(3000));
const tsBlobChunks = [];
const gen = encryptBlobChunks([tsPlain], {
  docId: 'doc-blob-ts',
  filename: 'from-ts.bin',
  mimeType: 'application/octet-stream',
  chunkSize: 16384,
});
let step = await gen.next();
while (!step.done) {
  tsBlobChunks.push(Buffer.from(step.value.encryptedChunk).toString('base64'));
  step = await gen.next();
}
const tsBlobRef = { ...step.value, blob_id: '1'.repeat(64), cipher_sha256: step.value.blob_id };

const tsReceipt = await issueRecipientReceiptCredential({
  envelopeId: tsSealedXWing.envelopeId,
  docSha256: input.doc_sha256,
  senderDid: tsSender.did,
  recipientPrivateJwk: tsRec.privateJwk,
  recipientPublicJwk: tsRec.publicJwk,
  verifiedAtMs: now * 1000,
});
const tsSuccession = await createKeySuccessionCert({
  oldPrivateJwk: tsSender.privateJwk,
  oldPublicJwk: tsSender.publicJwk,
  newPrivateJwk: tsRec.privateJwk,
  newPublicJwk: tsRec.publicJwk,
  issuedAt: now,
});

process.stdout.write(JSON.stringify({
  ts_sender_did: tsSender.did,
  ts_sender_key_hash: await keyHashFromDid(tsSender.did),
  ts_rec_did: tsRec.did,
  ts_manifest_xwing: tsManifestXWing,
  ts_manifest_p256: tsManifestP256,
  ts_sealed_xwing: tsSealedXWing.envelope,
  ts_sealed_xwing_id: tsSealedXWing.envelopeId,
  ts_sealed_p256: tsSealedP256.envelope,
  ts_blob_ref: tsBlobRef,
  ts_blob_chunks_b64: tsBlobChunks,
  ts_plain_blob_b64: tsPlain.toString('base64'),
  ts_receipt: tsReceipt,
  ts_succession: tsSuccession,
}));
`
	var out struct {
		TSSenderDID     string                         `json:"ts_sender_did"`
		TSSenderKH      string                         `json:"ts_sender_key_hash"`
		TSRecDID        string                         `json:"ts_rec_did"`
		TSManifestXWing send.EndpointManifest          `json:"ts_manifest_xwing"`
		TSManifestP256  send.EndpointManifest          `json:"ts_manifest_p256"`
		TSSealedXWing   string                         `json:"ts_sealed_xwing"`
		TSSealedXWingID string                         `json:"ts_sealed_xwing_id"`
		TSSealedP256    string                         `json:"ts_sealed_p256"`
		TSBlobRef       send.BlobRef                   `json:"ts_blob_ref"`
		TSBlobChunksB64 []string                       `json:"ts_blob_chunks_b64"`
		TSPlainBlobB64  string                         `json:"ts_plain_blob_b64"`
		TSReceipt       send.DeliveryReceiptCredential `json:"ts_receipt"`
		TSSuccession    send.KeySuccessionCert         `json:"ts_succession"`
	}

	goBlobRef.CipherSHA256, goBlobRef.BlobID = goBlobRef.BlobID, strings.Repeat("2", 64)
	runNodeScript(t, root, script, map[string]any{
		"now":                now,
		"go_sender_did":      goSender.DID,
		"go_sender_key_hash": goSenderKH,
		"go_rec_did":         goRecSign.DID,
		"go_rec_xwing_priv":  goRecXWing.PrivateJWKMap(),
		"go_rec_p256_priv":   goRecP256.PrivateJWKMap(),
		"go_manifest_xwing":  goManifestXWing,
		"go_manifest_p256":   goManifestP256,
		"go_sealed_xwing":    goSealedXWing.Envelope,
		"go_sealed_p256":     goSealedP256.Envelope,
		"doc_sha256":         docSHA,
		"go_blob_ref":        goBlobRef,
		"go_blob_chunks_b64": goBlobChunksB64,
		"go_plain_blob_b64":  base64.StdEncoding.EncodeToString(plainBlob),
		"go_receipt":         goReceipt,
		"go_succession":      goSucc,
	}, &out)

	// Verify TS -> Go outputs
	khGo, err := send.KeyHashFromDid(out.TSSenderDID)
	if err != nil || khGo != out.TSSenderKH {
		t.Fatalf("TS->Go key_hash mismatch: go=%s ts=%s err=%v", khGo, out.TSSenderKH, err)
	}
	if err := send.VerifySignedManifest(&out.TSManifestXWing, now); err != nil {
		t.Fatalf("Go VerifySignedManifest(TS X-Wing manifest): %v", err)
	}
	if err := send.VerifySignedManifest(&out.TSManifestP256, now); err != nil {
		t.Fatalf("Go VerifySignedManifest(TS P-256 manifest): %v", err)
	}
	if err := send.VerifyKeySuccession(&out.TSSuccession); err != nil {
		t.Fatalf("Go VerifyKeySuccession(TS): %v", err)
	}

	openedXW, err := send.OpenDeliveryEnvelopeString(out.TSSealedXWing, send.OpenEnvelopeOptions{
		RecipientKeys:     []*send.EncryptionKey{goRecXWing},
		RecipientDID:      goRecSign.DID,
		ExpectedSenderDID: out.TSSenderDID,
		DocSHA256:         docSHA,
		NowSec:            now,
	})
	if err != nil {
		t.Fatalf("Go OpenDeliveryEnvelope(TS X-Wing): %v", err)
	}
	if openedXW.EnvelopeID != out.TSSealedXWingID {
		t.Fatalf("envelope_id mismatch: go=%s ts=%s", openedXW.EnvelopeID, out.TSSealedXWingID)
	}
	var payloadXW map[string]any
	if err := json.Unmarshal(openedXW.PayloadRaw, &payloadXW); err != nil {
		t.Fatal(err)
	}
	if payloadXW["from"] != "typescript" || payloadXW["note"] != "相互運用テスト OK" {
		t.Fatalf("unexpected TS->Go X-Wing payload: %+v", payloadXW)
	}

	openedP256, err := send.OpenDeliveryEnvelopeString(out.TSSealedP256, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{goRecP256},
		RecipientDID:  goRecSign.DID,
		NowSec:        now,
	})
	if err != nil {
		t.Fatalf("Go OpenDeliveryEnvelope(TS P-256): %v", err)
	}
	if !strings.Contains(string(openedP256.PayloadRaw), "ECDH-ES+HKDF-256") {
		t.Fatalf("unexpected TS->Go P-256 payload: %s", string(openedP256.PayloadRaw))
	}

	dec, err := send.NewChunkDecryptor(&out.TSBlobRef, "doc-blob-ts")
	if err != nil {
		t.Fatalf("NewChunkDecryptor(TS blob): %v", err)
	}
	var recovered bytes.Buffer
	for _, b64 := range out.TSBlobChunksB64 {
		chunk, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatal(err)
		}
		p, err := dec.DecryptChunk(chunk)
		if err != nil {
			t.Fatalf("DecryptChunk(TS): %v", err)
		}
		recovered.Write(p)
	}
	if err := dec.Finish(); err != nil {
		t.Fatalf("ChunkDecryptor.Finish(TS): %v", err)
	}
	expectedPlain, _ := base64.StdEncoding.DecodeString(out.TSPlainBlobB64)
	if !bytes.Equal(recovered.Bytes(), expectedPlain) {
		t.Fatal("TS->Go chunked blob plaintext mismatch")
	}

	if err := send.VerifyReceiptCredential(&out.TSReceipt, out.TSRecDID); err != nil {
		t.Fatalf("Go VerifyReceiptCredential(TS): %v", err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestE2E_GoAndTS_WithNodeRelay(t *testing.T) {
	root := repoRoot(t)
	port := freePort(t)
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "relay.sqlite")
	blobDir := filepath.Join(tmpDir, "blobs")

	serverCmd := exec.Command("node", filepath.Join(root, "deploy", "container", "server.mjs"))
	serverCmd.Dir = root
	serverCmd.Env = append(os.Environ(),
		fmt.Sprintf("PORT=%d", port),
		"DB_PATH="+dbPath,
		"BLOB_DIR="+blobDir,
	)
	var serverLogs bytes.Buffer
	serverCmd.Stdout = &serverLogs
	serverCmd.Stderr = &serverLogs
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start node relay: %v", err)
	}
	t.Cleanup(func() {
		_ = serverCmd.Process.Kill()
		_ = serverCmd.Wait()
	})

	relayBase := fmt.Sprintf("http://127.0.0.1:%d/api/delivery/v1", port)
	client := send.NewClient(relayBase)

	// Wait for relay readiness via GET /receipt-issuer.
	var relayIssuerDID string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		issuer, err := client.GetReceiptIssuer(ctx)
		cancel()
		if err == nil && strings.HasPrefix(issuer, "did:jwk:") {
			relayIssuerDID = issuer
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if relayIssuerDID == "" {
		t.Fatalf("relay did not become ready in time:\n%s", serverLogs.String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Go creates Bob's identity, verifies /auth/session, and publishes Bob's manifest.
	bob, err := send.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bobKH, err := bob.KeyHash()
	if err != nil {
		t.Fatal(err)
	}
	sessTok, err := client.CreateAuthSession(ctx, bob.Signing)
	if err != nil {
		t.Fatalf("CreateAuthSession: %v", err)
	}
	if !strings.HasPrefix(sessTok, "sdd_sess_") {
		t.Fatalf("unexpected session token: %s", sessTok)
	}
	if _, err := client.PublishManifest(ctx, bob, 1); err != nil {
		t.Fatalf("PublishManifest(Bob): %v", err)
	}

	// 2. TypeScript creates Alice, publishes Alice's manifest, fetches Bob's manifest from Relay,
	//    and submits 10 X-Wing envelopes to Bob (forcing multi-page inbox pagination > 8 items).
	tsSubmitScript := `
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
  verifySignedManifest,
} from './protocol/delivery-envelope.js';
import { deliverEnvelopeToRelays } from './protocol/delivery-client.js';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const base = input.relay_base;

const aliceSign = await generateSigningKeyPair('ES256');
const aliceEnc = await generateEncryptionKeyPair('#enc-alice', 'X-Wing');
const aliceKH = await keyHashFromDid(aliceSign.did);
const aliceManifest = await createSignedManifest({
  rootPrivateJwk: aliceSign.privateJwk,
  rootPublicJwk: aliceSign.publicJwk,
  seq: 1,
  encryptionKeys: [{ id: aliceEnc.id, alg: aliceEnc.alg, publicKeyJwk: aliceEnc.publicJwk }],
  relays: [{ priority: 1, url: base, provider: 'custom' }],
});

const putRes = await fetch(base + '/manifests/' + aliceKH, {
  method: 'PUT',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(aliceManifest),
});
assert.equal(putRes.ok, true, 'PUT Alice manifest failed: ' + putRes.status);

const bobRes = await fetch(base + '/manifests/' + input.bob_key_hash);
assert.equal(bobRes.ok, true, 'GET Bob manifest failed: ' + bobRes.status);
const bobManifest = await bobRes.json();
await verifySignedManifest(bobManifest);

const sentIds = [];
for (let i = 0; i < 10; i++) {
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: aliceSign.privateJwk,
    senderPublicJwk: aliceSign.publicJwk,
    recipientManifest: bobManifest,
    docId: 'doc-ts-' + i,
    contentType: 'application/json',
    payload: { seq: i, text: 'TS->Go message #' + i },
  });
  const res = await deliverEnvelopeToRelays(bobManifest, sealed, {
    binary: i % 2 === 0,
    auth: { rootPrivateJwk: aliceSign.privateJwk, rootPublicJwk: aliceSign.publicJwk },
  });
  assert.equal(res.succeeded.length, 1);
  sentIds.push(sealed.envelopeId);
}

process.stdout.write(JSON.stringify({
  alice_did: aliceSign.did,
  alice_key_hash: aliceKH,
  alice_sign_priv: aliceSign.privateJwk,
  alice_sign_pub: aliceSign.publicJwk,
  alice_enc_priv: aliceEnc.privateJwk,
  sent_ids: sentIds,
}));
`
	var aliceState struct {
		AliceDID      string         `json:"alice_did"`
		AliceKH       string         `json:"alice_key_hash"`
		AliceSignPriv map[string]any `json:"alice_sign_priv"`
		AliceSignPub  map[string]any `json:"alice_sign_pub"`
		AliceEncPriv  map[string]any `json:"alice_enc_priv"`
		SentIDs       []string       `json:"sent_ids"`
	}
	runNodeScript(t, root, tsSubmitScript, map[string]any{
		"relay_base":   relayBase,
		"bob_key_hash": bobKH,
	}, &aliceState)

	// 3. Go (Bob) fetches all 10 items across paginated /inbox, decrypts and verifies every item.
	items, err := client.FetchInbox(ctx, bob, 0)
	if err != nil {
		t.Fatalf("Go FetchInbox(Bob): %v", err)
	}
	if len(items) != 10 {
		t.Fatalf("expected 10 paginated inbox items, got %d", len(items))
	}
	recReceipts := make(map[string]*send.DeliveryReceiptCredential, len(items))
	ackIDs := make([]string, 0, len(items))
	for i, it := range items {
		if it.SenderDID != aliceState.AliceDID {
			t.Fatalf("item %d sender_did mismatch: got %s", i, it.SenderDID)
		}
		var body map[string]any
		if err := json.Unmarshal(it.PayloadRaw, &body); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(fmt.Sprint(body["text"]), "TS->Go message #") {
			t.Fatalf("unexpected item %d payload: %+v", i, body)
		}
		vc, err := send.IssueRecipientReceiptCredential(
			it.EnvelopeID,
			send.SHA256Hex(it.PayloadRaw),
			it.SenderDID,
			bob.Signing,
			time.Now().UnixMilli(),
		)
		if err != nil {
			t.Fatal(err)
		}
		recReceipts[it.EnvelopeID] = vc
		ackIDs = append(ackIDs, it.EnvelopeID)
	}

	// 4. Go (Bob) ACKs all 10 items with RecipientReceiptCredentials and verifies RelayDeliveryReceiptCredentials.
	ackRes, err := client.AckEnvelopes(ctx, bob, ackIDs, recReceipts)
	if err != nil {
		t.Fatalf("AckEnvelopes: %v", err)
	}
	if ackRes.Removed != 10 || len(ackRes.DeliveryReceipts) != 10 {
		t.Fatalf("unexpected ack result: removed=%d receipts=%d", ackRes.Removed, len(ackRes.DeliveryReceipts))
	}
	for i := range ackRes.DeliveryReceipts {
		if err := send.VerifyReceiptCredential(&ackRes.DeliveryReceipts[i], relayIssuerDID); err != nil {
			t.Fatalf("verify delivery receipt %d: %v", i, err)
		}
	}
	afterAck, err := client.FetchInbox(ctx, bob, 0)
	if err != nil {
		t.Fatalf("FetchInbox after ack: %v", err)
	}
	if len(afterAck) != 0 {
		t.Fatalf("expected empty inbox after ack, got %d items", len(afterAck))
	}

	// 5. Reverse E2E: Go (Bob) sends encrypted binary COSE message + chunked Blob to TS (Alice).
	blobPlain := bytes.Repeat([]byte("Go-Relay-TS-Blob-Data-"), 2500)
	encBlob, err := send.NewChunkEncryptor("doc-e2e-blob", 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	var encParts [][]byte
	for off := 0; off < len(blobPlain); off += 16 * 1024 {
		end := min(off+16*1024, len(blobPlain))
		c, err := encBlob.EncryptChunk(blobPlain[off:end], end == len(blobPlain))
		if err != nil {
			t.Fatal(err)
		}
		encParts = append(encParts, c)
	}
	blobRef := encBlob.Finish("report.bin", "application/octet-stream")
	if err := client.UploadBlob(ctx, bob.Signing, blobRef.BlobID, bytes.Join(encParts, nil), []string{aliceState.AliceKH}); err != nil {
		t.Fatalf("UploadBlob(Go): %v", err)
	}

	sendRes, err := client.SendPayload(ctx, bob, aliceState.AliceKH, "doc-e2e-blob", "application/json", map[string]any{
		"kind":     "document",
		"text":     "Go->TS E2E with Blob!",
		"blob_ref": blobRef,
	}, true)
	if err != nil {
		t.Fatalf("SendPayload(Go->TS): %v", err)
	}
	if sendRes.SubmissionReceipt == nil {
		t.Fatal("expected SubmissionReceiptCredential from relay")
	}
	if err := send.VerifyReceiptCredential(sendRes.SubmissionReceipt, relayIssuerDID); err != nil {
		t.Fatalf("verify SubmissionReceiptCredential: %v", err)
	}

	// 6. TS (Alice) fetches inbox, opens Go's envelope, downloads & decrypts Go's chunked Blob, and ACKs with RecipientReceiptCredential.
	tsReceiveScript := `
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {
  decryptBlobBytes,
  openDeliveryEnvelope,
} from './protocol/delivery-envelope.js';
import {
  buildChallengeHeaders,
} from './protocol/delivery-client.js';
import {
  issueRecipientReceiptCredential,
  verifyDeliveryReceiptCredential,
} from './protocol/delivery-receipt.js';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const base = input.relay_base;

const inboxHeaders = await buildChallengeHeaders(input.alice_sign_priv, input.alice_sign_pub, base);
const inboxRes = await fetch(base + '/inbox', { headers: inboxHeaders });
assert.equal(inboxRes.ok, true, 'GET inbox failed: ' + inboxRes.status);
const inboxJson = await inboxRes.json();
assert.equal(inboxJson.items.length, 1);

const item = inboxJson.items[0];
assert.equal(item.envelope_id, input.expected_envelope_id);

const opened = await openDeliveryEnvelope(item.envelope, {
  recipientPrivateJwk: input.alice_enc_priv,
  recipientDid: input.alice_did,
  expectedSenderDid: input.bob_did,
});
assert.equal(opened.payload.text, 'Go->TS E2E with Blob!');

// Download and decrypt chunked blob uploaded by Go
const blobHeaders = await buildChallengeHeaders(input.alice_sign_priv, input.alice_sign_pub, base);
const blobRes = await fetch(base + '/blobs/' + opened.payload.blob_ref.blob_id, { headers: blobHeaders });
assert.equal(blobRes.ok, true, 'GET blob failed: ' + blobRes.status);
const encBytes = new Uint8Array(await blobRes.arrayBuffer());
const decBytes = await decryptBlobBytes(encBytes, opened.payload.blob_ref, opened.docId);
assert.equal(Buffer.from(decBytes).toString('base64'), input.expected_blob_plain_b64);

// ACK with RecipientReceiptCredential
const recVc = await issueRecipientReceiptCredential({
  envelopeId: item.envelope_id,
  docSha256: opened.payload.blob_ref.plain_sha256,
  senderDid: opened.senderDid,
  recipientPrivateJwk: input.alice_sign_priv,
  recipientPublicJwk: input.alice_sign_pub,
});
const ackHeaders = await buildChallengeHeaders(input.alice_sign_priv, input.alice_sign_pub, base);
const ackRes = await fetch(base + '/inbox/ack', {
  method: 'POST',
  headers: { 'content-type': 'application/json', ...ackHeaders },
  body: JSON.stringify({
    envelope_ids: [item.envelope_id],
    recipient_receipts: { [item.envelope_id]: recVc },
  }),
});
assert.equal(ackRes.ok, true, 'POST ack failed: ' + ackRes.status);
const ackJson = await ackRes.json();
assert.equal(ackJson.removed, 1);
const verDeliv = await verifyDeliveryReceiptCredential(ackJson.delivery_receipts[0], input.relay_issuer_did);
assert.equal(verDeliv.valid, true);
process.stdout.write(JSON.stringify({ ok: true }));
`
	var tsRecvOut struct {
		OK bool `json:"ok"`
	}
	runNodeScript(t, root, tsReceiveScript, map[string]any{
		"relay_base":              relayBase,
		"alice_did":               aliceState.AliceDID,
		"alice_sign_priv":         aliceState.AliceSignPriv,
		"alice_sign_pub":          aliceState.AliceSignPub,
		"alice_enc_priv":          aliceState.AliceEncPriv,
		"bob_did":                 bob.Signing.DID,
		"expected_envelope_id":    sendRes.EnvelopeID,
		"expected_blob_plain_b64": base64.StdEncoding.EncodeToString(blobPlain),
		"relay_issuer_did":        relayIssuerDID,
	}, &tsRecvOut)

	// 7. Go (Bob) fetches the complete 3-layer receipt chain via GET /receipts/:envelope_id and verifies all 3 VCs.
	recRecord, err := client.GetReceipts(ctx, bob.Signing, sendRes.EnvelopeID)
	if err != nil {
		t.Fatalf("GetReceipts(Go): %v", err)
	}
	if recRecord.SubmissionReceipt == nil || recRecord.DeliveryReceipt == nil || recRecord.RecipientReceipt == nil {
		t.Fatalf("expected all 3 receipt layers, got %+v", recRecord)
	}
	if err := send.VerifyReceiptCredential(recRecord.SubmissionReceipt, relayIssuerDID); err != nil {
		t.Fatalf("verify 3-layer submission receipt: %v", err)
	}
	if err := send.VerifyReceiptCredential(recRecord.DeliveryReceipt, relayIssuerDID); err != nil {
		t.Fatalf("verify 3-layer delivery receipt: %v", err)
	}
	if err := send.VerifyReceiptCredential(recRecord.RecipientReceipt, aliceState.AliceDID); err != nil {
		t.Fatalf("verify 3-layer recipient receipt: %v", err)
	}
}

func TestCrossLang_TS_Go_SocialGraphDelegationAuditCallIDAndJAR(t *testing.T) {
	root := repoRoot(t)
	const nowSec int64 = 1_800_000_000
	relays := []send.RelayEndpoint{{Priority: 1, URL: "https://send.sorane.dev/api/delivery/v1", Provider: "cloudflare"}}

	// Go-created artifacts
	principal, _ := send.GenerateES256SigningKey()
	recipient, _ := send.GenerateES256SigningKey()
	recEnc, _ := send.GenerateXWingEncryptionKey("#enc-rec")
	recEncEntry, _ := recEnc.ManifestEntry()
	recManifest, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     recipient.DID,
		Seq:            1,
		UpdatedAt:      nowSec,
		ExpiresAt:      nowSec + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{recEncEntry},
		Relays:         relays,
	}, recipient)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Go -> TS call_id AAD-bound envelope
	goCallSealed, err := send.SealDeliveryEnvelope(send.SealEnvelopeRequest{
		Sender:            principal,
		RecipientManifest: recManifest,
		DocID:             "doc-call-interop",
		ContentType:       "application/json",
		Payload: send.DeliveryPayload{
			Kind:   "webrtc.offer",
			Text:   "v=0",
			CallID: "call-interop-42",
		},
		NowSec: nowSec,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Go -> TS ApprovalAttestation & OrgOpenAuditEntryV2
	docSHA := strings.Repeat("a", 64)
	delDigest := strings.Repeat("b", 64)
	goApproval, err := send.IssueApprovalAttestation(principal, recipient.DID, docSHA, delDigest, nowSec)
	if err != nil {
		t.Fatal(err)
	}
	goAudit, err := send.SignAuditEntryV2(principal, send.OrgOpenAuditEntryV2{
		Seq:              1,
		PrevEntryHash:    send.GenesisAuditHash,
		Action:           "open",
		EnvelopeID:       goCallSealed.EnvelopeID,
		DocID:            "doc-call-interop",
		RecipientDID:     recipient.DID,
		OnBehalfOfDID:    principal.DID,
		ActorType:        send.ActorTypePrincipal,
		DelegationDigest: delDigest,
		TaskID:           "task-interop",
		Detail:           "opened & verified <ok>",
		OpenedAt:         nowSec,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Go -> TS Social Graph: Anchor+Endorsement Invite, Multi-use Upgrade, Knock+Upgrade
	anchor, _ := send.GenerateES256SigningKey()
	endorser, _ := send.GenerateES256SigningKey()
	goInvite, err := send.CreateChannelInvitation(
		relays, send.ChannelKindRelationship, send.PrivacyTierStandard, 600, 10, nowSec,
		anchor, "corp:jp:8000012010038", endorser, "ch-endorse-1", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	goPairwise, err := send.CreateChannelInvitation(relays, send.ChannelKindRelationship, send.PrivacyTierStandard, 600, 1, nowSec, nil, "", nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	goInviteUpgrade, err := send.CreateMultiUseInviteUpgrade(
		&goInvite.Invitation, goInvite.SigningKey,
		goPairwise.SigningKey.DID, goPairwise.Invitation.InviterManifest,
		recipient.DID, nowSec,
	)
	if err != nil {
		t.Fatal(err)
	}
	goKnockReq, err := send.CreateKnockRequest(principal, goPairwise.SigningKey.DID, goPairwise.Invitation.InviterManifest, recipient.DID, true, nowSec, nil)
	if err != nil {
		t.Fatal(err)
	}
	goKnockResp, err := send.CreateKnockUpgradeResponse(goKnockReq.KnockID, recipient, recManifest.SubjectDID, *recManifest, principal.DID, nowSec)
	if err != nil {
		t.Fatal(err)
	}

	// 4. Go -> TS OID4VP JAR JWT
	dcql, err := send.BuildStrictDCQLQuery("q1", "org.iso.18013.5.1.mDL", []send.DCQLClaimSpec{
		{Namespace: "org.iso.18013.5.1", ClaimName: "family_name"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	goJAR, err := send.SignOID4VPRequestJWT(principal, "https://verifier.example", "nonce-interop-1", dcql, "", nil, nil, nowSec, 300)
	if err != nil {
		t.Fatal(err)
	}

	script := `
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {
  generateSigningKeyPair,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
} from './protocol/delivery-envelope.js';
import {
  issueApprovalAttestation,
  verifyApprovalAttestation,
  createAuditEntryV2,
  verifyAuditEntryV2,
} from './protocol/agent-delegation.js';
import {
  createChannelInvitation,
  verifyChannelInvitation,
  createMultiUseInviteUpgrade,
  verifyMultiUseInviteUpgrade,
  createChannelKnockRequest,
  createKnockUpgradeResponse,
  verifyKnockUpgrade,
} from './protocol/social-graph.js';
import {
  signOid4vpRequestJwt,
  verifyOid4vpRequestJwt,
} from './protocol/agent-oid4vp.js';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const now = input.now;

// 1. Verify Go call_id AAD-bound envelope in TS
const openedCall = await openDeliveryEnvelope(input.go_call_sealed, {
  recipientPrivateJwk: input.rec_enc_priv,
  recipientDid: input.rec_did,
  callId: 'call-interop-42',
  now,
});
assert.equal(openedCall.payload.call_id, 'call-interop-42');
await assert.rejects(() => openDeliveryEnvelope(input.go_call_sealed, {
  recipientPrivateJwk: input.rec_enc_priv,
  recipientDid: input.rec_did,
  callId: 'wrong-call',
  now,
}));

// 2. Verify Go ApprovalAttestation and OrgOpenAuditEntryV2 in TS
const appRes = await verifyApprovalAttestation(input.go_approval, {
  principalDid: input.principal_did,
  recipientDid: input.rec_did,
  docSha256: input.doc_sha256,
  delegationDigest: input.del_digest,
  nowSec: now,
});
assert.equal(appRes.valid, true, 'TS rejected Go ApprovalAttestation: ' + appRes.reason);
const auditOk = await verifyAuditEntryV2(input.go_audit);
assert.equal(auditOk, true, 'TS rejected Go OrgOpenAuditEntryV2');

// 3. Verify Go Social Graph artifacts in TS
const mockGraph = {
  getChannel(id) {
    if (id !== 'ch-endorse-1') return null;
    return {
      channel_id: 'ch-endorse-1',
      status: 'active',
      peer_identity: { did: input.endorser_did, bucket: '0'.repeat(64) },
    };
  },
  hasActiveChannel(id) { return id === 'ch-endorse-1'; },
};
const invRes = await verifyChannelInvitation(input.go_invite, {
  nowSec: now,
  usedCount: 0,
  anchorTrust: 'vc_attested',
  contactGraph: mockGraph,
});
assert.equal(invRes.ok, true, 'TS rejected Go ChannelInvitation: ' + invRes.reason);

const upgRes = await verifyMultiUseInviteUpgrade(input.go_invite, input.go_invite_upgrade, input.rec_did, now);
assert.equal(upgRes.ok, true, 'TS rejected Go ChannelInviteUpgradeResponse: ' + upgRes.reason);

const knockRes = await verifyKnockUpgrade(input.go_knock_req, input.go_knock_resp, {
  targetTrust: 'vc_attested',
  policyPassed: true,
  nowSec: now,
});
assert.equal(knockRes.ok, true, 'TS rejected Go Knock+Upgrade: ' + knockRes.reason);

// 4. Verify Go OID4VP JAR in TS
const jarVer = await verifyOid4vpRequestJwt(input.go_jar, {
  expectedClientId: 'https://verifier.example',
  expectedNonce: 'nonce-interop-1',
  expectedSignerPublicJwk: input.principal_pub,
  nowSec: now + 10,
});
assert.equal(jarVer.clientId, 'https://verifier.example');

// === Reverse direction: TS -> Go ===
const tsSigner = await generateSigningKeyPair('ES256');
const tsAnchor = await generateSigningKeyPair('ES256');
const tsEndorser = await generateSigningKeyPair('ES256');
const tsSealedCall = await sealDeliveryEnvelope({
  senderPrivateJwk: tsSigner.privateJwk,
  senderPublicJwk: tsSigner.publicJwk,
  recipientManifest: input.rec_manifest,
  docId: 'doc-ts-call',
  contentType: 'application/json',
  payload: { kind: 'webrtc.answer', text: 'v=0', call_id: 'call-ts-99' },
  callId: 'call-ts-99',
  now,
});
const tsApproval = await issueApprovalAttestation({
  principalPrivateJwk: tsSigner.privateJwk,
  principalPublicJwk: tsSigner.publicJwk,
  recipientDid: input.rec_did,
  docSha256: input.doc_sha256,
  delegationDigest: input.del_digest,
  approvedAt: now,
});
const tsAudit = await createAuditEntryV2({
  seq: 1,
  action: 'open',
  envelopeId: tsSealedCall.envelopeId,
  docId: 'doc-ts-call',
  recipientDid: input.rec_did,
  openedByPrivateJwk: tsSigner.privateJwk,
  openedByPublicJwk: tsSigner.publicJwk,
  openedByKid: tsSigner.did + '#root',
  onBehalfOfDid: tsSigner.did,
  actorType: 'principal',
  detail: 'ts->go & <verified>',
  openedAt: now,
});
const relays = [{ priority: 1, url: 'https://send.sorane.dev/api/delivery/v1', provider: 'cloudflare' }];
const tsInv = await createChannelInvitation({
  relays,
  kind: 'relationship',
  privacyTier: 'standard',
  ttlSeconds: 600,
  maxUses: 5,
  nowSec: now,
  anchorSigner: { anchorDid: tsAnchor.did, anchorPrivateJwk: tsAnchor.privateJwk, anchorAlias: 'corp:jp:8000012010038' },
  endorserSigner: { endorserChannelId: 'ch-ts-endorse', endorserDid: tsEndorser.did, endorserPrivateJwk: tsEndorser.privateJwk },
});
const tsPair = await createChannelInvitation({ relays, nowSec: now });
const tsInvUpg = await createMultiUseInviteUpgrade({
  invitation: tsInv.invitation,
  inviterRendezvousIdentity: tsInv.identity,
  upgradedChannelIdentity: tsPair.identity,
  boundResponderDid: input.rec_did,
  nowSec: now,
});
const tsKnockReq = await createChannelKnockRequest({
  initiatorDid: tsSigner.did,
  initiatorPrivateJwk: tsSigner.privateJwk,
  initiatorChannelIdentity: tsPair.identity,
  targetAnchorDid: tsAnchor.did,
  isSensitive: true,
  nowSec: now,
});
const tsKnockResp = await createKnockUpgradeResponse({
  knockId: tsKnockReq.knock_id,
  responderDid: tsAnchor.did,
  responderPrivateJwk: tsAnchor.privateJwk,
  responderChannelIdentity: tsInv.identity,
  boundInitiatorDid: tsSigner.did,
  nowSec: now,
});
const tsJar = await signOid4vpRequestJwt({
  signerPrivateJwk: tsSigner.privateJwk,
  signerPublicJwk: tsSigner.publicJwk,
  clientId: 'https://ts-verifier.example',
  nonce: 'ts-nonce-99',
  dcqlQueryJson: input.dcql,
  ephemeralPublicJwk: tsSigner.publicJwk,
  iatSec: now,
  expSec: now + 300,
});

process.stdout.write(JSON.stringify({
  ts_signer_did: tsSigner.did,
  ts_endorser_did: tsEndorser.did,
  ts_sealed_call: tsSealedCall.envelope,
  ts_approval: tsApproval,
  ts_audit: tsAudit,
  ts_invite: tsInv.invitation,
  ts_invite_upgrade: tsInvUpg,
  ts_knock_req: tsKnockReq,
  ts_knock_resp: tsKnockResp,
  ts_jar: tsJar,
}));
`
	var out struct {
		TSSignerDID     string                           `json:"ts_signer_did"`
		TSEndorserDID   string                           `json:"ts_endorser_did"`
		TSSealedCall    string                           `json:"ts_sealed_call"`
		TSApproval      send.ApprovalAttestation         `json:"ts_approval"`
		TSAudit         send.OrgOpenAuditEntryV2         `json:"ts_audit"`
		TSInvite        send.ChannelInvitation           `json:"ts_invite"`
		TSInviteUpgrade send.ChannelInviteUpgradeResponse `json:"ts_invite_upgrade"`
		TSKnockReq      send.ChannelKnockRequest         `json:"ts_knock_req"`
		TSKnockResp     send.ChannelKnockUpgradeResponse `json:"ts_knock_resp"`
		TSJAR           string                           `json:"ts_jar"`
	}
	runNodeScript(t, root, script, map[string]any{
		"now":               nowSec,
		"principal_did":     principal.DID,
		"principal_pub":     principal.PublicJWK,
		"rec_did":           recipient.DID,
		"rec_enc_priv":      recEnc.PrivateJWKMap(),
		"rec_manifest":      recManifest,
		"doc_sha256":        docSHA,
		"del_digest":        delDigest,
		"endorser_did":      endorser.DID,
		"go_call_sealed":    goCallSealed.Envelope,
		"go_approval":       goApproval,
		"go_audit":          goAudit,
		"go_invite":         goInvite.Invitation,
		"go_invite_upgrade": goInviteUpgrade,
		"go_knock_req":      goKnockReq,
		"go_knock_resp":     goKnockResp,
		"go_jar":            goJAR,
		"dcql":              dcql,
	}, &out)

	// Verify TS -> Go call_id envelope
	openedTSCall, err := send.OpenDeliveryEnvelopeString(out.TSSealedCall, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{recEnc},
		RecipientDID:  recipient.DID,
		CallID:        "call-ts-99",
		NowSec:        nowSec,
	})
	if err != nil {
		t.Fatalf("Go failed to open TS call_id envelope: %v", err)
	}
	var tsPayload send.DeliveryPayload
	if err := json.Unmarshal(openedTSCall.PayloadRaw, &tsPayload); err != nil || tsPayload.CallID != "call-ts-99" {
		t.Fatalf("unexpected TS call_id payload: %+v err=%v", tsPayload, err)
	}

	// Verify TS -> Go ApprovalAttestation & OrgOpenAuditEntryV2
	if err := send.VerifyApprovalAttestationAt(&out.TSApproval, out.TSSignerDID, recipient.DID, docSHA, delDigest, nowSec, 86400); err != nil {
		t.Fatalf("Go rejected TS ApprovalAttestation: %v", err)
	}
	if err := send.VerifyAuditEntryV2(&out.TSAudit); err != nil {
		t.Fatalf("Go rejected TS OrgOpenAuditEntryV2: %v", err)
	}

	// Verify TS -> Go Social Graph artifacts
	goGraph := send.NewContactGraphStore()
	_ = goGraph.AddChannel(send.ChannelEntry{
		ChannelID: "ch-ts-endorse", ContactID: "c-ts", DID: recipient.DID, Bucket: strings.Repeat("1", 64),
		PeerDID: out.TSEndorserDID, Kind: send.ChannelKindRelationship, Establishment: send.EstablishmentInvite,
		Status: send.ChannelStatusActive, PrivacyTier: send.PrivacyTierStandard, KeyScope: send.KeyScope{Kind: "personal"},
		CreatedAt: nowSec, UpdatedAt: nowSec,
	})
	if err := send.VerifyChannelInvitation(&out.TSInvite, nowSec, 0, send.SocialTrustVcAttested, goGraph); err != nil {
		t.Fatalf("Go rejected TS ChannelInvitation: %v", err)
	}
	if err := send.VerifyMultiUseInviteUpgradeForResponder(&out.TSInvite, &out.TSInviteUpgrade, recipient.DID, nowSec); err != nil {
		t.Fatalf("Go rejected TS ChannelInviteUpgradeResponse: %v", err)
	}
	if err := send.VerifyKnockUpgrade(&out.TSKnockReq, &out.TSKnockResp, send.SocialTrustVcAttested, true, nowSec); err != nil {
		t.Fatalf("Go rejected TS Knock+Upgrade: %v", err)
	}

	// Verify TS -> Go OID4VP JAR
	jarClaims, err := send.VerifyOID4VPRequestJWT(out.TSJAR, out.TSSignerDID, nowSec+10)
	if err != nil {
		t.Fatalf("Go rejected TS OID4VP JAR: %v", err)
	}
	if jarClaims["iss"] != "https://ts-verifier.example" || jarClaims["nonce"] != "ts-nonce-99" {
		t.Fatalf("unexpected TS JAR claims: %+v", jarClaims)
	}
}
