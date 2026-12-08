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
  | sha384
  | sha512
  | sha3_256
  | blake3
  deriving DecidableEq, Repr

def HashAlg.families : HashAlg → List CryptoFamily
  | .sha256 => [.sha2]
  | .sha384 => [.sha2]
  | .sha512 => [.sha2]
  | .sha3_256 => [.sha3]
  | .blake3 => [.blake3]

def HashAlg.quantumLevel : HashAlg → Nat
  | .sha256 => 2
  | .sha384 => 5
  | .sha512 => 5
  | .sha3_256 => 2
  | .blake3 => 2

/-- KDF algorithms participating in KEK and vault key derivation agility. -/
inductive KdfAlg where
  | hkdfSha256
  | hkdfSha384
  | hkdfSha512
  | hkdfSha3_256
  | kmac256
  deriving DecidableEq, Repr

def KdfAlg.families : KdfAlg → List CryptoFamily
  | .hkdfSha256 => [.sha2]
  | .hkdfSha384 => [.sha2]
  | .hkdfSha512 => [.sha2]
  | .hkdfSha3_256 => [.sha3]
  | .kmac256 => [.sha3]

def KdfAlg.quantumLevel : KdfAlg → Nat
  | .hkdfSha256 => 2
  | .hkdfSha384 => 5
  | .hkdfSha512 => 5
  | .hkdfSha3_256 => 2
  | .kmac256 => 3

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
  | .aesCamelliaCascade => [.aes, .camellia, .sha3]

def AeadAlg.quantumLevel : AeadAlg → Nat
  | .aes256Gcm => 5
  | .camellia256Gcm => 5
  | .chacha20Poly1305 => 5
  | .aesCamelliaCascade => 5

/-- KEM algorithms with explicit transitive family dependencies and NIST PQC levels. -/
inductive AgileKemAlg where
  | ecdhEsP256
  | xWing
  | mlKem1024
  deriving DecidableEq, Repr

def AgileKemAlg.families : AgileKemAlg → List CryptoFamily
  | .ecdhEsP256 => [.ecdhP256, .sha2]
  | .xWing => [.mlKem, .x25519, .sha3]
  | .mlKem1024 => [.mlKem, .sha3]

def AgileKemAlg.quantumLevel : AgileKemAlg → Nat
  | .ecdhEsP256 => 0
  | .xWing => 3
  | .mlKem1024 => 5

/-- Signature algorithms with explicit hash-family dependencies. -/
inductive AgileSigningAlg where
  | es256
  | mlDsa65
  | mlDsa87
  | fnDsa512
  | slhDsaSha2_128f
  | slhDsaShake128f
  deriving DecidableEq, Repr

def AgileSigningAlg.families : AgileSigningAlg → List CryptoFamily
  | .es256 => [.ecdsaP256, .sha2]
  | .mlDsa65 => [.mlDsa, .sha3]
  | .mlDsa87 => [.mlDsa, .sha3]
  | .fnDsa512 => [.fnDsa, .sha3]
  | .slhDsaSha2_128f => [.slhDsa, .sha2]
  | .slhDsaShake128f => [.slhDsa, .sha3]

def AgileSigningAlg.quantumLevel : AgileSigningAlg → Nat
  | .es256 => 0
  | .mlDsa65 => 3
  | .mlDsa87 => 5
  | .fnDsa512 => 1
  | .slhDsaSha2_128f => 1
  | .slhDsaShake128f => 1

/-- Policy assigning a lifecycle state to every cryptographic family plus an optional quantum floor. -/
structure AgilityPolicy where
  familyState : CryptoFamily → LifecycleState
  minQuantumSecurityLevel : Nat := 0

/-- Helper folding a non-empty list of dependency families via LifecycleState.min. -/
def effectiveStateNonEmpty (policy : AgilityPolicy) : CryptoFamily → List CryptoFamily → LifecycleState
  | f, [] => policy.familyState f
  | f, g :: gs => LifecycleState.min (policy.familyState f) (effectiveStateNonEmpty policy g gs)

/-- Effective lifecycle state of an algorithm is the meet of all its dependency families.
    Empty family lists fail closed to `denied`. -/
def effectiveState (policy : AgilityPolicy) : List CryptoFamily → LifecycleState
  | [] => .denied
  | f :: fs => effectiveStateNonEmpty policy f fs

/-- Unified algorithm evaluation combining transitive family meet with minQuantumSecurityLevel. -/
def effectiveAlgorithmState (policy : AgilityPolicy) (fams : List CryptoFamily) (qLevel : Nat) :
    LifecycleState :=
  if qLevel < policy.minQuantumSecurityLevel then
    .denied
  else
    effectiveState policy fams

/-- Theorem 0: Empty dependency family lists fail closed to `denied`. -/
theorem effectiveState_empty_fail_closed (policy : AgilityPolicy) :
    effectiveState policy [] = .denied := rfl

private theorem effectiveStateNonEmpty_mem_denied (policy : AgilityPolicy)
    (hd : CryptoFamily) (tl : List CryptoFamily)
    (f : CryptoFamily) (hmem : f ∈ hd :: tl) (hden : policy.familyState f = .denied) :
    effectiveStateNonEmpty policy hd tl = .denied := by
  induction tl generalizing hd with
  | nil =>
    cases hmem with
    | head => exact hden
    | tail _ h => cases h
  | cons g gs ih =>
    simp only [effectiveStateNonEmpty]
    cases hmem with
    | head => rw [hden, LifecycleState.min_denied_left]
    | tail _ htl => rw [ih g htl, LifecycleState.min_denied_right]

theorem effectiveState_mem_denied (policy : AgilityPolicy) (fams : List CryptoFamily)
    (f : CryptoFamily) (hmem : f ∈ fams) (hden : policy.familyState f = .denied) :
    effectiveState policy fams = .denied := by
  cases fams with
  | nil => cases hmem
  | cons hd tl => exact effectiveStateNonEmpty_mem_denied policy hd tl f hmem hden

private theorem effectiveStateNonEmpty_mem_no_mint (policy : AgilityPolicy)
    (hd : CryptoFamily) (tl : List CryptoFamily)
    (f : CryptoFamily) (hmem : f ∈ hd :: tl) (hno : (policy.familyState f).canMint = false) :
    (effectiveStateNonEmpty policy hd tl).canMint = false := by
  induction tl generalizing hd with
  | nil =>
    cases hmem with
    | head => exact hno
    | tail _ h => cases h
  | cons g gs ih =>
    simp only [effectiveStateNonEmpty]
    cases hmem with
    | head => exact LifecycleState.min_canMint_false_left _ _ hno
    | tail _ htl => exact LifecycleState.min_canMint_false_right _ _ (ih g htl)

theorem effectiveState_mem_no_mint (policy : AgilityPolicy) (fams : List CryptoFamily)
    (f : CryptoFamily) (hmem : f ∈ fams) (hno : (policy.familyState f).canMint = false) :
    (effectiveState policy fams).canMint = false := by
  cases fams with
  | nil => cases hmem
  | cons hd tl => exact effectiveStateNonEmpty_mem_no_mint policy hd tl f hmem hno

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
  simp [AeadAlg.families, effectiveState, effectiveStateNonEmpty, haes, hcam]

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
  · simp [AgileSigningAlg.families, effectiveState, effectiveStateNonEmpty, LifecycleState.min, hecdsa, hsha2, LifecycleState.canMint]
  · unfold selectBestByPolicy
    simp [AgileSigningAlg.families, effectiveState, effectiveStateNonEmpty, LifecycleState.min, hecdsa, hsha2, hmldsa, hsha3]
  · simp [canVerifySuccession, AgileSigningAlg.families, effectiveState, effectiveStateNonEmpty, LifecycleState.min,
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
    effectiveStateNonEmpty, LifecycleState.canVerify, hsha2, hsha3]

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

/-- Theorem 10: Transitive SHA-2 kill switch also denies ECDH-ES+HKDF-256 (P-256 KEM). -/
theorem sha2_kill_switch_excludes_ecdh_p256 (policy : AgilityPolicy)
    (hsha2 : policy.familyState .sha2 = .denied) :
    effectiveState policy AgileKemAlg.ecdhEsP256.families = .denied := by
  exact effectiveState_mem_denied policy _ .sha2 (by simp [AgileKemAlg.families]) hsha2

/-- Theorem 11: Any algorithm below policy.minQuantumSecurityLevel is strictly denied,
    preventing CNSA 2.0 bypasses regardless of family lifecycle states. -/
theorem effectiveAlgorithmState_below_quantum_floor_denied (policy : AgilityPolicy)
    (fams : List CryptoFamily) (qLevel : Nat)
    (hbelow : qLevel < policy.minQuantumSecurityLevel) :
    effectiveAlgorithmState policy fams qLevel = .denied := by
  simp [effectiveAlgorithmState, hbelow]

/-- Canonical CNSA 2.0 strict policy (NIST Category 5 floor). -/
def cnsa2StrictPolicy : AgilityPolicy :=
  { familyState := fun f =>
      match f with
      | .aes | .mlKem | .mlDsa | .sha2 => .preferred
      | .sha3 => .allowed
      | _ => .denied
    minQuantumSecurityLevel := 5 }

/-- Theorem 12: CNSA 2.0 strict policy denies X-Wing (Cat. 3), ML-DSA-65 (Cat. 3),
    SHA-256 (Cat. 2), KMAC256 (Cat. 3), and ES256 (Cat. 0). -/
theorem cnsa2_strict_blocks_non_cat5 :
    effectiveAlgorithmState cnsa2StrictPolicy AgileKemAlg.xWing.families AgileKemAlg.xWing.quantumLevel = .denied ∧
    effectiveAlgorithmState cnsa2StrictPolicy AgileSigningAlg.mlDsa65.families AgileSigningAlg.mlDsa65.quantumLevel = .denied ∧
    effectiveAlgorithmState cnsa2StrictPolicy HashAlg.sha256.families HashAlg.sha256.quantumLevel = .denied ∧
    effectiveAlgorithmState cnsa2StrictPolicy KdfAlg.kmac256.families KdfAlg.kmac256.quantumLevel = .denied ∧
    effectiveAlgorithmState cnsa2StrictPolicy AgileSigningAlg.es256.families AgileSigningAlg.es256.quantumLevel = .denied := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> decide

/-- Theorem 13: CNSA 2.0 strict policy permits minting with the Category 5 suite
    (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, HKDF-SHA384). -/
theorem cnsa2_strict_allows_cat5_suite :
    (effectiveAlgorithmState cnsa2StrictPolicy AgileKemAlg.mlKem1024.families AgileKemAlg.mlKem1024.quantumLevel).canMint = true ∧
    (effectiveAlgorithmState cnsa2StrictPolicy AgileSigningAlg.mlDsa87.families AgileSigningAlg.mlDsa87.quantumLevel).canMint = true ∧
    (effectiveAlgorithmState cnsa2StrictPolicy AeadAlg.aes256Gcm.families AeadAlg.aes256Gcm.quantumLevel).canMint = true ∧
    (effectiveAlgorithmState cnsa2StrictPolicy HashAlg.sha384.families HashAlg.sha384.quantumLevel).canMint = true ∧
    (effectiveAlgorithmState cnsa2StrictPolicy KdfAlg.hkdfSha384.families KdfAlg.hkdfSha384.quantumLevel).canMint = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> decide

/-- Strict CNSA 2.0 manifest readiness check: every active KEM, signing alg, and capability must be Cat. 5. -/
structure ManifestCryptoProfile where
  signingAlg : AgileSigningAlg
  activeKems : List AgileKemAlg
  aeadCaps : List AeadAlg
  hashCaps : List HashAlg
  kdfCaps : List KdfAlg
  deriving DecidableEq, Repr

def isCnsa2CompliantManifest (m : ManifestCryptoProfile) : Bool :=
  (m.signingAlg.quantumLevel ≥ 5) &&
  !m.activeKems.isEmpty &&
  m.activeKems.all (fun k => k.quantumLevel ≥ 5) &&
  !m.aeadCaps.isEmpty &&
  m.aeadCaps.all (fun a => a.quantumLevel ≥ 5) &&
  !m.hashCaps.isEmpty &&
  m.hashCaps.all (fun h => h.quantumLevel ≥ 5) &&
  !m.kdfCaps.isEmpty &&
  m.kdfCaps.all (fun k => k.quantumLevel ≥ 5)

/-- Theorem 14: A manifest retaining any active non-Cat. 5 KEM (such as X-Wing) is NOT CNSA 2.0 compliant. -/
theorem assessCnsa2Readiness_rejects_active_non_cat5_kem (m : ManifestCryptoProfile)
    (k : AgileKemAlg) (hmem : k ∈ m.activeKems) (hlow : k.quantumLevel < 5) :
    isCnsa2CompliantManifest m = false := by
  unfold isCnsa2CompliantManifest
  have hall : m.activeKems.all (fun x => decide (x.quantumLevel ≥ 5)) = false := by
    cases hres : m.activeKems.all (fun x => decide (x.quantumLevel ≥ 5))
    · rfl
    · have hk : decide (k.quantumLevel ≥ 5) = true := (List.all_eq_true.mp hres) k hmem
      have hge : k.quantumLevel ≥ 5 := of_decide_eq_true hk
      omega
  simp [hall]

/-- Data-at-rest Vault envelope model for agile re-encryption (`rekey_vault_bytes`). -/
structure VaultEnvelope where
  kdf : KdfAlg
  aead : AeadAlg
  payload : String
  deriving DecidableEq, Repr

def rekeyVault (policy : AgilityPolicy) (env : VaultEnvelope)
    (newKdf : KdfAlg) (newAead : AeadAlg) : Option VaultEnvelope :=
  let oldOk :=
    (effectiveAlgorithmState policy env.kdf.families env.kdf.quantumLevel).canVerify &&
    (effectiveAlgorithmState policy env.aead.families env.aead.quantumLevel).canVerify
  let newOk :=
    (effectiveAlgorithmState policy newKdf.families newKdf.quantumLevel).canMint &&
    (effectiveAlgorithmState policy newAead.families newAead.quantumLevel).canMint
  if oldOk && newOk then
    some { kdf := newKdf, aead := newAead, payload := env.payload }
  else
    none

/-- Theorem 15: Vault rekeying NEVER mints with a verifyOnly or denied KDF/AEAD and preserves payload identity. -/
theorem rekey_vault_never_mints_restricted_and_preserves_payload (policy : AgilityPolicy)
    (env out : VaultEnvelope) (newKdf : KdfAlg) (newAead : AeadAlg)
    (h : rekeyVault policy env newKdf newAead = some out) :
    (effectiveAlgorithmState policy newKdf.families newKdf.quantumLevel).canMint = true ∧
    (effectiveAlgorithmState policy newAead.families newAead.quantumLevel).canMint = true ∧
    out.payload = env.payload := by
  unfold rekeyVault at h
  dsimp only at h
  split at h
  · rename_i hcond
    injection h with hEq
    subst hEq
    simp only [Bool.and_eq_true] at hcond
    exact ⟨hcond.2.1, hcond.2.2, rfl⟩
  · cases h

/-- Theorem 16: Vault rekeying rejects decrypting from a denied legacy algorithm. -/
theorem rekey_vault_rejects_denied_old (policy : AgilityPolicy)
    (env : VaultEnvelope) (newKdf : KdfAlg) (newAead : AeadAlg)
    (hden : effectiveAlgorithmState policy env.kdf.families env.kdf.quantumLevel = .denied ∨
            effectiveAlgorithmState policy env.aead.families env.aead.quantumLevel = .denied) :
    rekeyVault policy env newKdf newAead = none := by
  unfold rekeyVault
  rcases hden with hk | ha
  · simp [hk, LifecycleState.canVerify]
  · simp [ha, LifecycleState.canVerify]

end DeliverySpec.CryptoAgility
