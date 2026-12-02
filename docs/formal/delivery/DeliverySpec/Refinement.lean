/-
  Distributed Document Delivery v2 — Deepened Formal Verification (Refinement)
  Verifies:
    1. Thread Status Lattice (Strong Eventual Consistency across out-of-order relays).
    2. 3-Layer Key Hierarchy (Operational Subkey expiry/revocation & KeySuccessionCert).
    3. Time-Window & Replay Protection for Tenant PoP JWT (iat/exp/jti bounds).
    4. Multi-Recipient (CC) Blob Reference-Counted ACK & GC Safety.
-/
import DeliverySpec.Basic
import DeliverySpec.Trace

namespace DeliverySpec.Refinement

open DeliverySpec.Trace

/-- 1. Thread Status Monotonic Join (Lattice) for Order-Independent Convergence. -/
def statusRank : ThreadStatus → Nat
  | .submitted => 0
  | .needsClarification => 1
  | .escalated => 2
  | .resubmitted => 3
  | .accepted => 4

/-- Terminal absorption: once `accepted`, status stays `accepted` regardless of late messages. -/
def statusJoin (a b : ThreadStatus) : ThreadStatus :=
  if b == .accepted || a == .accepted then .accepted
  else if statusRank b > statusRank a then b
  else a

theorem statusJoin_idempotent (a : ThreadStatus) : statusJoin a a = a := by
  cases a <;> simp [statusJoin, statusRank]

theorem statusJoin_accepted_absorbing (a : ThreadStatus) :
    statusJoin a .accepted = .accepted ∧ statusJoin .accepted a = .accepted := by
  cases a <;> simp [statusJoin]

theorem statusJoin_assoc (a b c : ThreadStatus) :
    statusJoin (statusJoin a b) c = statusJoin a (statusJoin b c) := by
  cases a <;> cases b <;> cases c <;> simp [statusJoin, statusRank]

/-- 2. Operational Subkey Verification & KeySuccessionCert Safety. -/
structure SigningSubkey where
  kid : String
  expiresAt : Option Timestamp
  deriving DecidableEq, Repr

def verifySubkeyActive (subkeys : List SigningSubkey) (kid : String) (now : Timestamp) : Bool :=
  subkeys.any (fun s =>
    s.kid == kid &&
    match s.expiresAt with
    | some exp => now < exp
    | none => true)

theorem expired_subkey_rejected (sub : SigningSubkey) (exp now : Timestamp)
    (hexp : sub.expiresAt = some exp) (hle : exp ≤ now) :
    verifySubkeyActive [sub] sub.kid now = false := by
  unfold verifySubkeyActive
  simp [hexp, Nat.not_lt.mpr hle]

theorem revoked_subkey_rejected (subkeys : List SigningSubkey) (kid : String) (now : Timestamp)
    (hnotmem : ∀ s ∈ subkeys, s.kid ≠ kid) :
    verifySubkeyActive subkeys kid now = false := by
  unfold verifySubkeyActive
  simp only [List.any_eq_false, Bool.and_eq_true, beq_iff_eq, not_and]
  intro s hs hkid
  exact absurd hkid (hnotmem s hs)

structure SuccessionCertModel where
  oldDid : Did
  newDid : Did
  oldSigValid : Bool
  newSigValid : Bool
  deriving DecidableEq, Repr

def pinVaultWithSuccession (prev : PinnedEntry) (incoming : PinnedEntry)
    (cert : Option SuccessionCertModel) : TofuResult :=
  if prev.did == incoming.did then
    pinVault (some prev) incoming false
  else
    match cert with
    | some c =>
      if c.oldDid == prev.did && c.newDid == incoming.did && c.oldSigValid && c.newSigValid then
        .pinned incoming
      else
        .rejectedDidMismatch
    | none => .rejectedDidMismatch

theorem succession_requires_both_signatures (prev incoming : PinnedEntry) (cert : SuccessionCertModel)
    (hne : prev.did ≠ incoming.did)
    (hmissing : cert.oldSigValid = false ∨ cert.newSigValid = false) :
    pinVaultWithSuccession prev incoming (some cert) = .rejectedDidMismatch := by
  unfold pinVaultWithSuccession
  have hbeq : (prev.did == incoming.did) = false := beq_false_of_ne hne
  rcases hmissing with h1 | h2
  · simp [hbeq, h1]
  · simp [hbeq, h2]

/-- 3. Tenant PoP JWT Replay & Clock-Skew Bounds (§9.2). -/
structure PopJwt where
  iat : Timestamp
  exp : Timestamp
  jti : String
  deriving DecidableEq, Repr

def verifyPopJwt (jwt : PopJwt) (now : Timestamp) (seenJtis : List String) : Bool :=
  jwt.iat ≤ jwt.exp &&
  (jwt.exp - jwt.iat) ≤ 300 &&
  jwt.iat ≤ now + 60 &&
  now < jwt.exp &&
  !(jwt.jti ∈ seenJtis)

theorem pop_jwt_no_replay (jwt : PopJwt) (now : Timestamp) (seenJtis : List String)
    (hseen : jwt.jti ∈ seenJtis) :
    verifyPopJwt jwt now seenJtis = false := by
  unfold verifyPopJwt
  simp [hseen]

theorem pop_jwt_bounded_lifetime (jwt : PopJwt) (now : Timestamp) (seenJtis : List String)
    (hvalid : verifyPopJwt jwt now seenJtis = true) :
    now < jwt.iat + 301 := by
  unfold verifyPopJwt at hvalid
  simp only [Bool.and_eq_true] at hvalid
  have h2 : jwt.exp - jwt.iat ≤ 300 := of_decide_eq_true hvalid.1.1.1.2
  have h4 : now < jwt.exp := of_decide_eq_true hvalid.1.2
  have h5 : jwt.exp ≤ 300 + jwt.iat := Nat.le_add_of_sub_le h2
  rw [Nat.add_comm] at h5
  exact Nat.lt_of_lt_of_le h4 (Nat.le_trans h5 (Nat.le_succ _))

/-- 4. Multi-Recipient (CC) Blob Reference-Counted ACK & GC Safety. -/
structure CcBlobEntry where
  owner : KeyHash
  recipients : List KeyHash
  expiresAt : Timestamp
  deriving DecidableEq, Repr

structure CcBlobStore where
  blobs : BlobId → Option CcBlobEntry

def ackBlobCc (s : CcBlobStore) (bid : BlobId) (caller : KeyHash) : CcBlobStore :=
  match s.blobs bid with
  | none => s
  | some entry =>
    if entry.owner == caller then
      { blobs := fun x => if x == bid then none else s.blobs x }
    else if caller ∈ entry.recipients then
      let remaining := entry.recipients.filter (fun r => r != caller)
      if remaining.isEmpty then
        { blobs := fun x => if x == bid then none else s.blobs x }
      else
        { blobs := fun x => if x == bid then some { entry with recipients := remaining } else s.blobs x }
    else
      s

theorem cc_unread_recipient_blob_preserved (s : CcBlobStore) (bid : BlobId)
    (entry : CcBlobEntry) (r₁ r₂ : KeyHash)
    (hex : s.blobs bid = some entry)
    (hnotowner : entry.owner ≠ r₁)
    (hr₂_mem : r₂ ∈ entry.recipients)
    (hne : r₂ ≠ r₁) :
    ∃ entry', (ackBlobCc s bid r₁).blobs bid = some entry' ∧ r₂ ∈ entry'.recipients := by
  unfold ackBlobCc
  simp [hex, hnotowner]
  split
  · next _ =>
    have hrem : r₂ ∈ entry.recipients.filter (fun r => r != r₁) := by
      rw [List.mem_filter]
      exact ⟨hr₂_mem, by simp [hne]⟩
    split
    · next hempty => exact absurd (hempty r₂ hr₂_mem) hne
    · exact ⟨{ entry with recipients := entry.recipients.filter (fun r => r != r₁) }, by simp, hrem⟩
  · exact ⟨entry, hex, hr₂_mem⟩

end DeliverySpec.Refinement
