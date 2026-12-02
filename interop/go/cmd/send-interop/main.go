// SPDX-License-Identifier: MIT OR Apache-2.0

// Command send-interop provides a lightweight standalone CLI for verifying
// Sorane Send protocol interoperability from Go.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/sorane-dev/send/interop/go/send"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "keygen":
		err = cmdKeygen(args)
	case "verify-manifest":
		err = cmdVerifyManifest(args)
	case "verify-receipt":
		err = cmdVerifyReceipt(args)
	case "e2e":
		err = cmdE2E(args)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: send-interop <keygen|verify-manifest|verify-receipt|e2e> [flags]")
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	alg := fs.String("alg", send.AlgXWing, "encryption key algorithm (X-Wing or ECDH-ES+HKDF-256)")
	_ = fs.Parse(args)

	sig, err := send.GenerateES256SigningKey()
	if err != nil {
		return err
	}
	var enc *send.EncryptionKey
	switch *alg {
	case send.AlgXWing:
		enc, err = send.GenerateXWingEncryptionKey("#enc-1")
	case send.AlgECDHESHKDF256:
		enc, err = send.GenerateP256EncryptionKey("#enc-1")
	default:
		return fmt.Errorf("unsupported alg: %s", *alg)
	}
	if err != nil {
		return err
	}
	kh, err := sig.KeyHash()
	if err != nil {
		return err
	}
	out := map[string]any{
		"did":                 sig.DID,
		"key_hash":            kh,
		"signing_private_jwk": sig.PrivateJWKMap(),
		"encryption_jwk":      enc.PrivateJWKMap(),
	}
	encJSON := json.NewEncoder(os.Stdout)
	encJSON.SetEscapeHTML(false)
	encJSON.SetIndent("", "  ")
	return encJSON.Encode(out)
}

func cmdVerifyManifest(args []string) error {
	fs := flag.NewFlagSet("verify-manifest", flag.ExitOnError)
	file := fs.String("file", "", "manifest JSON file (default: stdin)")
	now := fs.Int64("now", time.Now().Unix(), "unix timestamp for expiry check")
	_ = fs.Parse(args)

	data, err := readInput(*file)
	if err != nil {
		return err
	}
	var m send.EndpointManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	if err := send.VerifySignedManifest(&m, *now); err != nil {
		return err
	}
	kh, err := send.KeyHashFromDid(m.SubjectDID)
	if err != nil {
		return err
	}
	fmt.Printf("ok: subject_did=%s key_hash=%s seq=%d\n", m.SubjectDID, kh, m.Seq)
	return nil
}

func cmdVerifyReceipt(args []string) error {
	fs := flag.NewFlagSet("verify-receipt", flag.ExitOnError)
	file := fs.String("file", "", "receipt VC JSON file (default: stdin)")
	issuer := fs.String("issuer", "", "expected issuer DID (optional)")
	_ = fs.Parse(args)

	data, err := readInput(*file)
	if err != nil {
		return err
	}
	var vc send.DeliveryReceiptCredential
	if err := json.Unmarshal(data, &vc); err != nil {
		return err
	}
	if err := send.VerifyReceiptCredential(&vc, *issuer); err != nil {
		return err
	}
	fmt.Printf("ok: issuer=%s type=%v\n", vc.Issuer, vc.Type)
	return nil
}

func cmdE2E(args []string) error {
	fs := flag.NewFlagSet("e2e", flag.ExitOnError)
	relayURL := fs.String("relay", "http://127.0.0.1:8080/api/delivery/v1", "relay API base URL")
	msg := fs.String("message", "Hello from independent Go client!", "test message text")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client := send.NewClient(*relayURL)
	issuerDID, err := client.GetReceiptIssuer(ctx)
	if err != nil {
		return fmt.Errorf("get receipt-issuer: %w", err)
	}
	alice, err := send.GenerateIdentity()
	if err != nil {
		return err
	}
	bob, err := send.GenerateIdentity()
	if err != nil {
		return err
	}
	bobKH, err := bob.KeyHash()
	if err != nil {
		return err
	}
	if _, err := client.PublishManifest(ctx, bob, 1); err != nil {
		return fmt.Errorf("publish manifest: %w", err)
	}
	sendRes, err := client.SendText(ctx, alice, bobKH, *msg)
	if err != nil {
		return fmt.Errorf("send text: %w", err)
	}
	if sendRes.SubmissionReceipt != nil {
		if err := send.VerifyReceiptCredential(sendRes.SubmissionReceipt, issuerDID); err != nil {
			return fmt.Errorf("verify submission receipt: %w", err)
		}
	}
	items, err := client.FetchInbox(ctx, bob, 0)
	if err != nil {
		return fmt.Errorf("fetch inbox: %w", err)
	}
	if len(items) != 1 || items[0].EnvelopeID != sendRes.EnvelopeID {
		return fmt.Errorf("unexpected inbox items count=%d", len(items))
	}
	recVC, err := send.IssueRecipientReceiptCredential(
		items[0].EnvelopeID,
		send.SHA256Hex(items[0].PayloadRaw),
		items[0].SenderDID,
		bob.Signing,
		time.Now().UnixMilli(),
	)
	if err != nil {
		return err
	}
	ackRes, err := client.AckEnvelopes(ctx, bob, []string{items[0].EnvelopeID}, map[string]*send.DeliveryReceiptCredential{
		items[0].EnvelopeID: recVC,
	})
	if err != nil {
		return fmt.Errorf("ack: %w", err)
	}
	for i := range ackRes.DeliveryReceipts {
		if err := send.VerifyReceiptCredential(&ackRes.DeliveryReceipts[i], issuerDID); err != nil {
			return fmt.Errorf("verify delivery receipt: %w", err)
		}
	}
	fmt.Printf("ok: e2e passed envelope_id=%s removed=%d receipts=%d\n",
		sendRes.EnvelopeID, ackRes.Removed, len(ackRes.DeliveryReceipts))
	return nil
}

func readInput(path string) ([]byte, error) {
	if path == "" {
		return os.ReadFile("/dev/stdin")
	}
	return os.ReadFile(path)
}
