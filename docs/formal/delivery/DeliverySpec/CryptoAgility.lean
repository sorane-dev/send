/-
  Distributed Document Delivery — Full-Stack Cryptographic Agility & Fire Drill Model (Lean 4)
  Matches:
    - docs/design/crypto-agility-and-fire-drill.md
    - docs/design/crypto-agility-and-fire-drill-ja.md
    - docs/security/cbom.cdx.json

  Verifies:
    1. 4-State Algorithm Lifecycle (preferred / allowed / verifyOnly / denied)
    2. Transitive Family Kill-Switch (denying SHA-2 excludes SHA-256, HKDF-SHA256, ES256, SLH-DSA-SHA2)
    3. Non-Downgrade & Preferred Selection across KEM / Signing / AEAD / Hash / KDF
    4. AES Break Fire Drill failover to Camellia-256-GCM / ChaCha20-Poly1305 & Cascade survival
    5. ES256 Verify-Only Fire Drill (blocks new ES256 minting while preserving KeySuccessionCert verification)
    6. Self-Describing TaggedDigest algorithm confusion rejection
    7. Audit-Chain Hash Epoch Transition tamper evidence
-/

import DeliverySpec.Basic

namespace DeliverySpec.CryptoAgility

/-- Primitive cryptographic families tracked by the agility policy engine. -/
inductive CryptoFamily where
  | sha2
  | sha3
  | blake3
  | aes
  | camellia
  | chacha20
  | ecdsaP256
  | ecdhP256
  | mlKem
  | x25519
  | mlDsa
  | fnDsa
  | slhDsa
  deriving DecidableEq, Repr

/-- 4-stage lifecycle state for algorithms and cryptographic families. -/
inductive LifecycleState where
  | preferred
  | allowed
  | verifyOnly
  | denied
  deriving DecidableEq, Repr

def LifecycleState.canMint : LifecycleState → Bool
  | .preferred => true
  | .allowed => true
  | .verifyOnly => false
  | .denied => false

def LifecycleState.canVerify : LifecycleState → Bool
  | .preferred => true
  | .allowed => true
  | .verifyOnly => true
  | .denied => false

/-- Meet (strictest / most restrictive) of two lifecycle states. -/
def LifecycleState.min : LifecycleState → LifecycleState → LifecycleState
  | .denied, _ => .denied
  | _, .denied => .denied
  | .verifyOnly, _ => .verifyOnly
  | _, .verifyOnly => .verifyOnly
  | .allowed, _ => .allowed
  | _, .allowed => .allowed
  | .preferred, .preferred => .preferred

theorem LifecycleState.min_denied_left (s : LifecycleState) :
    LifecycleState.min .denied s = .denied := by
  cases s <;> rfl

theorem LifecycleState.min_denied_right (s : LifecycleState) :
    LifecycleState.min s .denied = .denied := by
  cases s <;> rfl

theorem LifecycleState.min_canMint_false_left (a b : LifecycleState) (h : a.canMint = false) :
    (LifecycleState.min a b).canMint = false := by
  cases a <;> cases b <;> simp [LifecycleState.canMint, LifecycleState.min] at h ⊢

theorem LifecycleState.min_canMint_false_right (a b : LifecycleState) (h : b.canMint = false) :
    (LifecycleState.min a b).canMint = false := by
  cases a <;> cases b <;> simp [LifecycleState.canMint, LifecycleState.min] at h ⊢

/-- Hash algorithms participating in protocol-level hash agility. -/
inductive HashAlg where
  | sha256
  | sha3_256
  | blake3
  deriving DecidableEq, Repr

def HashAlg.families : HashAlg → List CryptoFamily
  | .sha256 => [.sha2]
  | .sha3_256 => [.sha3]
  | .blake3 => [.blake3]

/-- KDF algorithms participating in KEK and vault key derivation agility. -/
inductive KdfAlg where
  | hkdfSha256
  | hkdfSha3_256
  | kmac256
  deriving DecidableEq, Repr

def KdfAlg.families : KdfAlg → List CryptoFamily
  | .hkdfSha256 => [.sha2]
  | .hkdfSha3_256 => [.sha3]
  | .kmac256 => [.sha3]

/-- AEAD algorithms providing structural diversity (SPN, Feistel, ARX, Hybrid Cascade). -/
inductive AeadAlg where
  | aes256Gcm
  | camellia256Gcm
  | chacha20Poly1305
  | aesCamelliaCascade
  deriving DecidableEq, Repr

def AeadAlg.families : AeadAlg → List CryptoFamily
  | .aes256Gcm => [.aes]
  | .camellia256Gcm => [.camellia]
  | .chacha20Poly1305 => [.chacha20]
  | .aesCamelliaCascade => [.aes, .camellia]

/-- Signature algorithms with explicit hash-family dependencies. -/
inductive AgileSigningAlg where
  | es256
  | mlDsa65
  | fnDsa512
  | slhDsaSha2_128f
  | slhDsaShake128f
  deriving DecidableEq, Repr

def AgileSigningAlg.families : AgileSigningAlg → List CryptoFamily
  | .es256 => [.ecdsaP256, .sha2]
  | .mlDsa65 => [.mlDsa, .sha3]
  | .fnDsa512 => [.fnDsa, .sha3]
  | .slhDsaSha2_128f => [.slhDsa, .sha2]
  | .slhDsaShake128f => [.slhDsa, .sha3]

/-- Policy assigning a lifecycle state to every cryptographic family. -/
structure AgilityPolicy where
  familyState : CryptoFamily → LifecycleState

/-- Effective lifecycle state of an algorithm is the meet of all its dependency families. -/
def effectiveState (policy : AgilityPolicy) : List CryptoFamily → LifecycleState
  | [] => .preferred
  | f :: fs => LifecycleState.min (policy.familyState f) (effectiveState policy fs)

theorem effectiveState_mem_denied (policy : AgilityPolicy) (fams : List CryptoFamily)
    (f : CryptoFamily) (hmem : f ∈ fams) (hden : policy.familyState f = .denied) :
    effectiveState policy fams = .denied := by
  induction fams with
  | nil => cases hmem
  | cons hd tl ih =>
    simp only [effectiveState]
    cases hmem with
    | head =>
      rw [hden, LifecycleState.min_denied_left]
    | tail _ htl =>
      rw [ih htl, LifecycleState.min_denied_right]

theorem effectiveState_mem_no_mint (policy : AgilityPolicy) (fams : List CryptoFamily)
    (f : CryptoFamily) (hmem : f ∈ fams) (hno : (policy.familyState f).canMint = false) :
    (effectiveState policy fams).canMint = false := by
  induction fams with
  | nil => cases hmem
  | cons hd tl ih =>
    simp only [effectiveState]
    cases hmem with
    | head =>
      exact LifecycleState.min_canMint_false_left _ _ hno
    | tail _ htl =>
      exact LifecycleState.min_canMint_false_right _ _ (ih htl)

/-- Select the highest-ranked mintable candidate (preferred before allowed; never verifyOnly/denied). -/
def selectBestByPolicy {α : Type} (policy : AgilityPolicy) (famsOf : α → List CryptoFamily)
    (candidates : List α) : Option α :=
  let pref := candidates.filter (fun a => effectiveState policy (famsOf a) == .preferred)
  match pref with
  | x :: _ => some x
  | [] =>
    let allow := candidates.filter (fun a => effectiveState policy (famsOf a) == .allowed)
    match allow with
    | y :: _ => some y
    | [] => none

private theorem head_of_filter_satisfies {α : Type} (p : α → Bool) (xs : List α) (x : α)
    (rest : List α) (h : xs.filter p = x :: rest) : x ∈ xs ∧ p x = true := by
  have hmem : x ∈ xs.filter p := by rw [h]; exact List.mem_cons_self
  exact List.mem_filter.mp hmem

/-- Theorem 1: Policy-driven selection NEVER mints with a verifyOnly or denied algorithm. -/
theorem selectBest_never_mints_restricted {α : Type} (policy : AgilityPolicy)
    (famsOf : α → List CryptoFamily) (candidates : List α) (chosen : α)
    (h : selectBestByPolicy policy famsOf candidates = some chosen) :
    chosen ∈ candidates ∧ (effectiveState policy (famsOf chosen)).canMint = true := by
  unfold selectBestByPolicy at h
  cases hpref : candidates.filter (fun a => effectiveState policy (famsOf a) == .preferred) with
  | cons x rest =>
    rw [hpref] at h
    injection h with hEq
    subst hEq
    have ⟨hmem, hst⟩ := head_of_filter_satisfies _ _ _ _ hpref
    have hst' : effectiveState policy (famsOf x) = .preferred := beq_iff_eq.mp hst
    exact ⟨hmem, by rw [hst']; rfl⟩
  | nil =>
    rw [hpref] at h
    cases hallow : candidates.filter (fun a => effectiveState policy (famsOf a) == .allowed) with
    | cons y rest =>
      rw [hallow] at h
      injection h with hEq
      subst hEq
      have ⟨hmem, hst⟩ := head_of_filter_satisfies _ _ _ _ hallow
      have hst' : effectiveState policy (famsOf y) = .allowed := beq_iff_eq.mp hst
      exact ⟨hmem, by rw [hst']; rfl⟩
    | nil =>
      rw [hallow] at h
      cases h

/-- Theorem 2: Non-downgrade — if any candidate is preferred, selection MUST return a preferred one. -/
theorem selectBest_prefers_preferred {α : Type} (policy : AgilityPolicy)
    (famsOf : α → List CryptoFamily) (candidates : List α)
    (p : α) (hp_mem : p ∈ candidates)
    (hp_pref : effectiveState policy (famsOf p) = .preferred) :
    ∃ chosen, selectBestByPolicy policy famsOf candidates = some chosen ∧
      effectiveState policy (famsOf chosen) = .preferred := by
  unfold selectBestByPolicy
  have hnonempty : (candidates.filter (fun a => effectiveState policy (famsOf a) == .preferred)) ≠ [] := by
    intro hemp
    have hmem : p ∈ candidates.filter (fun a => effectiveState policy (famsOf a) == .preferred) :=
      List.mem_filter.mpr ⟨hp_mem, beq_iff_eq.mpr hp_pref⟩
    rw [hemp] at hmem
    cases hmem
  cases hpref : candidates.filter (fun a => effectiveState policy (famsOf a) == .preferred) with
  | nil => exact absurd hpref hnonempty
  | cons x rest =>
    have ⟨_, hst⟩ := head_of_filter_satisfies _ _ _ _ hpref
    exact ⟨x, rfl, beq_iff_eq.mp hst⟩

/-- Theorem 3: Transitive SHA-2 kill switch blocks SHA-256, HKDF-SHA256, ES256, and SLH-DSA-SHA2-128f. -/
theorem sha2_kill_switch_excludes_all_sha2_dependents (policy : AgilityPolicy)
    (hsha2 : policy.familyState .sha2 = .denied) :
    effectiveState policy HashAlg.sha256.families = .denied ∧
    effectiveState policy KdfAlg.hkdfSha256.families = .denied ∧
    effectiveState policy AgileSigningAlg.es256.families = .denied ∧
    effectiveState policy AgileSigningAlg.slhDsaSha2_128f.families = .denied := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · exact effectiveState_mem_denied policy _ .sha2 (by simp [HashAlg.families]) hsha2
  · exact effectiveState_mem_denied policy _ .sha2 (by simp [KdfAlg.families]) hsha2
  · exact effectiveState_mem_denied policy _ .sha2 (by simp [AgileSigningAlg.families]) hsha2
  · exact effectiveState_mem_denied policy _ .sha2 (by simp [AgileSigningAlg.families]) hsha2

/-- Theorem 4: AES break Fire Drill automatically fails over to Camellia-256-GCM without selecting AES. -/
theorem aes_kill_switch_selects_camellia (policy : AgilityPolicy)
    (haes : policy.familyState .aes = .denied)
    (hcam : policy.familyState .camellia = .preferred) :
    selectBestByPolicy policy AeadAlg.families [.aes256Gcm, .camellia256Gcm] = some .camellia256Gcm := by
  unfold selectBestByPolicy
  simp [AeadAlg.families, effectiveState, LifecycleState.min, haes, hcam]

/-- Theorem 5: Hybrid AES × Camellia cascade retains at least one intact family under any single-family break. -/
theorem cascade_survives_single_family_break (policy : AgilityPolicy)
    (hsingle : (policy.familyState .aes = .denied ∧ (policy.familyState .camellia).canMint = true) ∨
               (policy.familyState .camellia = .denied ∧ (policy.familyState .aes).canMint = true)) :
    ∃ f ∈ AeadAlg.aesCamelliaCascade.families, (policy.familyState f).canMint = true := by
  rcases hsingle with ⟨_, hcam⟩ | ⟨_, haes⟩
  · exact ⟨.camellia, by simp [AeadAlg.families], hcam⟩
  · exact ⟨.aes, by simp [AeadAlg.families], haes⟩

/-- Succession certificate verification model under lifecycle policy. -/
def canVerifySuccession (policy : AgilityPolicy) (oldAlg newAlg : AgileSigningAlg) : Bool :=
  (effectiveState policy oldAlg.families).canVerify &&
  (effectiveState policy newAlg.families).canMint

/-- Theorem 6: ES256 verify-only Fire Drill blocks new ES256 minting, selects ML-DSA-65, and preserves KeySuccessionCert verification. -/
theorem es256_verify_only_fire_drill (policy : AgilityPolicy)
    (hecdsa : policy.familyState .ecdsaP256 = .verifyOnly)
    (hsha2 : policy.familyState .sha2 = .preferred)
    (hmldsa : policy.familyState .mlDsa = .preferred)
    (hsha3 : policy.familyState .sha3 = .preferred) :
    (effectiveState policy AgileSigningAlg.es256.families).canMint = false ∧
    selectBestByPolicy policy AgileSigningAlg.families [.es256, .mlDsa65] = some .mlDsa65 ∧
    canVerifySuccession policy .es256 .mlDsa65 = true := by
  refine ⟨?_, ?_, ?_⟩
  · simp [AgileSigningAlg.families, effectiveState, LifecycleState.min, hecdsa, hsha2, LifecycleState.canMint]
  · unfold selectBestByPolicy
    simp [AgileSigningAlg.families, effectiveState, LifecycleState.min, hecdsa, hsha2, hmldsa, hsha3]
  · simp [canVerifySuccession, AgileSigningAlg.families, effectiveState, LifecycleState.min,
      hecdsa, hsha2, hmldsa, hsha3, LifecycleState.canVerify, LifecycleState.canMint]

/-- Self-describing digest carrying its hash algorithm tag. -/
structure TaggedDigest where
  alg : HashAlg
  hexValue : String
  deriving DecidableEq, Repr

/-- Verify a claimed digest against an expected digest under the active agility policy. -/
def verifyTaggedDigest (policy : AgilityPolicy) (claimed expected : TaggedDigest) : Bool :=
  (effectiveState policy claimed.alg.families).canVerify &&
  (claimed.alg == expected.alg) &&
  (claimed.hexValue == expected.hexValue)

/-- Theorem 7: Algorithm confusion between two TaggedDigests is always rejected, even if hex bytes collide. -/
theorem tagged_digest_alg_confusion_rejected (policy : AgilityPolicy)
    (claimed expected : TaggedDigest) (hne : claimed.alg ≠ expected.alg) :
    verifyTaggedDigest policy claimed expected = false := by
  unfold verifyTaggedDigest
  have hbeq : (claimed.alg == expected.alg) = false := beq_false_of_ne hne
  simp [hbeq]

/-- Audit chain entry supporting per-entry hash algorithm epoch transitions. -/
structure AgileAuditEntry where
  seq : Nat
  hashAlg : HashAlg
  prevDigest : TaggedDigest
  entryDigest : TaggedDigest
  deriving DecidableEq, Repr

/-- Verify a 2-entry transition link (e.g. SHA-256 epoch -> SHA3-256 epoch). -/
def verifyAuditTransitionLink (policy : AgilityPolicy)
    (prevEntry nextEntry : AgileAuditEntry) : Bool :=
  (nextEntry.seq == prevEntry.seq + 1) &&
  (effectiveState policy nextEntry.hashAlg.families).canVerify &&
  verifyTaggedDigest policy nextEntry.prevDigest prevEntry.entryDigest

/-- Theorem 8: Cross-epoch audit chain transition succeeds when old hash is verifyOnly and new hash is preferred. -/
theorem audit_chain_epoch_transition_valid (policy : AgilityPolicy)
    (prevEntry nextEntry : AgileAuditEntry)
    (hsha2 : policy.familyState .sha2 = .verifyOnly)
    (hsha3 : policy.familyState .sha3 = .preferred)
    (hprevAlg : prevEntry.entryDigest.alg = .sha256)
    (hnextAlg : nextEntry.hashAlg = .sha3_256)
    (hseq : nextEntry.seq = prevEntry.seq + 1)
    (hlink : nextEntry.prevDigest = prevEntry.entryDigest) :
    verifyAuditTransitionLink policy prevEntry nextEntry = true := by
  unfold verifyAuditTransitionLink verifyTaggedDigest
  simp [hseq, hlink, hprevAlg, hnextAlg, HashAlg.families, effectiveState,
    LifecycleState.min, LifecycleState.canVerify, hsha2, hsha3]

/-- Theorem 9: Tampering with either the hash value or algorithm tag across an epoch boundary is always detected. -/
theorem audit_chain_epoch_transition_tamper_evident (policy : AgilityPolicy)
    (prevEntry nextEntry : AgileAuditEntry)
    (htamper : nextEntry.prevDigest ≠ prevEntry.entryDigest) :
    verifyAuditTransitionLink policy prevEntry nextEntry = false := by
  rcases prevEntry with ⟨pseq, palg, pprev, ⟨peAlg, peHex⟩⟩
  rcases nextEntry with ⟨nseq, nalg, ⟨npAlg, npHex⟩, nent⟩
  unfold verifyAuditTransitionLink verifyTaggedDigest
  simp only
  cases halg : (npAlg == peAlg)
  · simp
  · cases hval : (npHex == peHex)
    · simp
    · exfalso
      apply htamper
      have h1 : npAlg = peAlg := beq_iff_eq.mp halg
      have h2 : npHex = peHex := beq_iff_eq.mp hval
      subst h1; subst h2; rfl

end DeliverySpec.CryptoAgility
