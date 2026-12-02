/-
  Distributed Document Delivery v2 — Cryptographic & Envelope Binding Properties
  Verifies:
    1. HNDL Preservation: X-Wing exclusivity when both X-Wing and P-256 keys are present.
    2. Algorithm Confusion Rejection: KeyType must match COSE header algorithm.
    3. Recipient & External AAD Binding: Prevents misdelivery / tampering.
-/
import DeliverySpec.Basic

namespace DeliverySpec.Crypto

structure EncryptionKeyEntry where
  id : String
  alg : EncryptionAlg
  kty : KeyType
  deriving DecidableEq, Repr

def EncryptionKeyEntry.validKty (k : EncryptionKeyEntry) : Bool :=
  match k.alg, k.kty with
  | .xWing, .akpXWing => true
  | .ecdhEsHkdf256, .ecP256 => true
  | _, _ => false

/--
  Key selection policy (§5.4):
  If any valid X-Wing key is present in the manifest, select ONLY X-Wing keys.
  Otherwise fall back to valid ECDH-ES+HKDF-256 keys.
  Never wrap the same CEK for both X-Wing and classical P-256 simultaneously.
-/
def selectWrapKeys (keys : List EncryptionKeyEntry) : List EncryptionKeyEntry :=
  let xwingKeys := keys.filter (fun k => k.alg == .xWing && k.validKty)
  if !xwingKeys.isEmpty then
    xwingKeys
  else
    keys.filter (fun k => k.alg == .ecdhEsHkdf256 && k.validKty)

theorem selectWrapKeys_hndl_exclusive (keys : List EncryptionKeyEntry)
    (h : ∃ k ∈ keys, k.alg = .xWing ∧ k.validKty = true) :
    ∀ k ∈ selectWrapKeys keys, k.alg = .xWing := by
  rcases h with ⟨k₀, hk₀_mem, hk₀_alg, hk₀_valid⟩
  have hnonempty : (keys.filter (fun k => k.alg == .xWing && k.validKty)).isEmpty = false := by
    simp only [Bool.eq_false_iff, ne_eq, List.isEmpty_iff, List.filter_eq_nil_iff]
    intro h_all_false
    have := h_all_false k₀ hk₀_mem
    simp [hk₀_alg, hk₀_valid] at this
  intro k hk
  unfold selectWrapKeys at hk
  simp [hnonempty] at hk
  exact hk.2.1

theorem selectWrapKeys_no_mixed_classical_and_pqc (keys : List EncryptionKeyEntry) :
    ¬ (∃ k₁ ∈ selectWrapKeys keys, k₁.alg = .xWing) ∨
      ¬ (∃ k₂ ∈ selectWrapKeys keys, k₂.alg = .ecdhEsHkdf256) := by
  by_cases h : (keys.filter (fun k => k.alg == .xWing && k.validKty)).isEmpty
  · left
    intro ⟨k₁, hk₁, hk₁_alg⟩
    unfold selectWrapKeys at hk₁
    simp [h] at hk₁
    rw [hk₁_alg] at hk₁
    cases hk₁.2.1
  · right
    intro ⟨k₂, hk₂, hk₂_alg⟩
    unfold selectWrapKeys at hk₂
    simp [h] at hk₂
    rw [hk₂_alg] at hk₂
    cases hk₂.2.1

/-- Signing key algorithm confusion check (§5.4). -/
def signingKeyMatchesAlg (alg : SigningAlg) (kty : KeyType) : Bool :=
  match alg, kty with
  | .es256, .ecP256 => true
  | .slhDsaSha2_128f, .akpSlhDsa => true
  | .fnDsa512, .akpFnDsa => true
  | _, _ => false

theorem alg_confusion_rejected (alg : SigningAlg) (kty : KeyType)
    (h : signingKeyMatchesAlg alg kty = true) :
    (alg = .es256 ∧ kty = .ecP256) ∨
    (alg = .slhDsaSha2_128f ∧ kty = .akpSlhDsa) ∨
    (alg = .fnDsa512 ∧ kty = .akpFnDsa) := by
  cases alg <;> cases kty <;> simp [signingKeyMatchesAlg] at h <;> simp

/-- External AAD structure (§5.2). -/
structure ExternalAAD where
  protocol : String := "sorane.delivery.v2"
  senderDid : Did
  recipientDid : Did
  docId : String
  contentType : String
  deriving DecidableEq, Repr

structure SealedEnvelopeModel where
  envelopeId : EnvelopeId
  aad : ExternalAAD
  ciphertextValid : Bool
  deriving DecidableEq, Repr

def openEnvelope (env : SealedEnvelopeModel) (expectedRecipient : Did) (expectedDocId : String) :
    Option ExternalAAD :=
  if env.ciphertextValid &&
     env.aad.protocol == "sorane.delivery.v2" &&
     env.aad.recipientDid == expectedRecipient &&
     env.aad.docId == expectedDocId then
    some env.aad
  else
    none

theorem openEnvelope_recipient_binding (env : SealedEnvelopeModel)
    (r₁ r₂ : Did) (docId : String) (hne : r₁ ≠ r₂)
    (h₁ : (openEnvelope env r₁ docId).isSome) :
    openEnvelope env r₂ docId = none := by
  unfold openEnvelope at *
  split at h₁
  · next hcond =>
    simp only [Bool.and_eq_true, beq_iff_eq] at hcond
    have hrec : env.aad.recipientDid = r₁ := hcond.1.2
    have hneq : (env.aad.recipientDid == r₂) = false := by
      simp [hrec, hne]
    simp [hneq]
  · contradiction

end DeliverySpec.Crypto
