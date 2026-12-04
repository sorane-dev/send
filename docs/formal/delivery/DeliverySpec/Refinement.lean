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

/-- 1. Thread Status Join-Semilattice reconciled with `Bcp.nextThreadStatus`.
    Carries `updatedAt` so cyclic transitions prior to acceptance (e.g.
    `resubmitted` at `t1` -> `needsClarification` at `t2 > t1`) are preserved,
    while `accepted` remains strictly terminal/absorbing and equal-timestamp
    conflicts resolve deterministically via `statusRank`. -/
def statusRank : ThreadStatus → Nat
  | .submitted => 0
  | .needsClarification => 1
  | .escalated => 2
  | .resubmitted => 3
  | .accepted => 4

structure TimestampedStatus where
  status : ThreadStatus
  updatedAt : Timestamp
  deriving DecidableEq, Repr

/-- Total linear-order key for non-accepted thread statuses: `(updatedAt, statusRank)`. -/
def statusOrderKey (s : TimestampedStatus) : Nat :=
  s.updatedAt * 5 + statusRank s.status

private theorem statusRank_lt_five (s : ThreadStatus) : statusRank s < 5 := by
  cases s <;> decide

private theorem statusOrderKey_inj (a b : TimestampedStatus)
    (h : statusOrderKey a = statusOrderKey b) : a = b := by
  cases a with | mk sa ta =>
  cases b with | mk sb tb =>
  unfold statusOrderKey at h
  dsimp only [Timestamp] at ta tb h
  cases sa <;> cases sb <;> simp only [statusRank] at h
  all_goals first | omega | (have ht : ta = tb := (by omega); rw [ht])

private theorem nat_max_le_elim (x y : Nat) :
    (x ≤ y ∧ max x y = y) ∨ (y ≤ x ∧ max x y = x) := by
  by_cases h : x ≤ y
  · exact Or.inl ⟨h, Nat.max_eq_right h⟩
  · have h' : y ≤ x := by omega
    exact Or.inr ⟨h', Nat.max_eq_left h'⟩

private theorem nat_max_comm (x y : Nat) : max x y = max y x := by
  rcases nat_max_le_elim x y with ⟨h, hm⟩ | ⟨h, hm⟩
  · rw [hm, Nat.max_eq_left h]
  · rw [hm, Nat.max_eq_right h]

private theorem nat_max_assoc (x y z : Nat) : max (max x y) z = max x (max y z) := by
  rcases nat_max_le_elim x y with ⟨h1, hm1⟩ | ⟨h1, hm1⟩ <;>
  rcases nat_max_le_elim y z with ⟨h2, hm2⟩ | ⟨h2, hm2⟩ <;>
  rw [hm1, hm2]
  · exact (Nat.max_eq_right (Nat.le_trans h1 h2)).symm
  · exact (Nat.max_eq_right h1).symm
  · rw [Nat.max_eq_left (Nat.le_trans h2 h1), Nat.max_eq_left h1]

/-- Terminal absorption + freshest-timestamp join-semilattice for multi-relay convergence. -/
def statusJoin (a b : TimestampedStatus) : TimestampedStatus :=
  if a.status == .accepted || b.status == .accepted then
    { status := .accepted, updatedAt := max a.updatedAt b.updatedAt }
  else if statusOrderKey a < statusOrderKey b then
    b
  else
    a

theorem statusJoin_updatedAt (x y : TimestampedStatus) :
    (statusJoin x y).updatedAt = max x.updatedAt y.updatedAt := by
  cases x with | mk sx tx =>
  cases y with | mk sy ty =>
  unfold statusJoin
  cases hacc : (sx == .accepted || sy == .accepted) with
  | true => simp
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    have hrx := statusRank_lt_five sx
    have hry := statusRank_lt_five sy
    unfold statusOrderKey
    dsimp only [Timestamp] at tx ty ⊢
    by_cases hlt : tx * 5 + statusRank sx < ty * 5 + statusRank sy
    · simp only [hlt, ↓reduceIte]
      have hle : tx ≤ ty := by omega
      exact (Nat.max_eq_right hle).symm
    · simp only [hlt, ↓reduceIte]
      have hle : ty ≤ tx := by omega
      exact (Nat.max_eq_left hle).symm

private theorem statusJoin_eq_accepted_iff (x y : TimestampedStatus) :
    (statusJoin x y).status = .accepted ↔ x.status = .accepted ∨ y.status = .accepted := by
  unfold statusJoin
  by_cases hx : x.status = .accepted
  · simp [hx]
  · by_cases hy : y.status = .accepted
    · simp [hy]
    · have hbx : (x.status == .accepted) = false := beq_false_of_ne hx
      have hby : (y.status == .accepted) = false := beq_false_of_ne hy
      simp only [hbx, hby, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
      by_cases hlt : statusOrderKey x < statusOrderKey y
      · simp [hlt, hx, hy]
      · simp [hlt, hx, hy]

private theorem statusJoin_non_accepted (x y : TimestampedStatus)
    (hx : x.status ≠ .accepted) (hy : y.status ≠ .accepted) :
    statusJoin x y = if statusOrderKey x < statusOrderKey y then y else x := by
  unfold statusJoin
  have hbx : (x.status == .accepted) = false := beq_false_of_ne hx
  have hby : (y.status == .accepted) = false := beq_false_of_ne hy
  simp only [hbx, hby, Bool.or_self, Bool.false_eq_true, ↓reduceIte]

theorem statusJoin_idempotent (a : TimestampedStatus) : statusJoin a a = a := by
  cases a with | mk sa ta =>
  unfold statusJoin
  cases sa
  · simp
  · simp
  · simp
  · simp
  · simp [Nat.max_eq_left (Nat.le_refl ta)]

theorem statusJoin_accepted_absorbing (a : TimestampedStatus) (t : Timestamp) :
    (statusJoin a { status := .accepted, updatedAt := t }).status = .accepted ∧
    (statusJoin { status := .accepted, updatedAt := t } a).status = .accepted := by
  unfold statusJoin
  simp

theorem statusJoin_comm (a b : TimestampedStatus) : statusJoin a b = statusJoin b a := by
  unfold statusJoin
  cases ha : (a.status == .accepted) <;> cases hb : (b.status == .accepted)
  · simp only [Bool.or_self, Bool.false_eq_true, ↓reduceIte]
    by_cases h1 : statusOrderKey a < statusOrderKey b
    · have h2 : ¬ (statusOrderKey b < statusOrderKey a) := by omega
      simp [h1, h2]
    · by_cases h2 : statusOrderKey b < statusOrderKey a
      · simp [h1, h2]
      · have heq : statusOrderKey a = statusOrderKey b := by omega
        have hab : a = b := statusOrderKey_inj a b heq
        simp [hab]
  · simp [nat_max_comm]
  · simp [nat_max_comm]
  · simp [nat_max_comm]

theorem statusJoin_assoc (a b c : TimestampedStatus) :
    statusJoin (statusJoin a b) c = statusJoin a (statusJoin b c) := by
  by_cases hacc : a.status = .accepted ∨ b.status = .accepted ∨ c.status = .accepted
  · have h1 : (statusJoin (statusJoin a b) c).status = .accepted := by
      rw [statusJoin_eq_accepted_iff, statusJoin_eq_accepted_iff]
      rcases hacc with ha | hb | hc
      · exact Or.inl (Or.inl ha)
      · exact Or.inl (Or.inr hb)
      · exact Or.inr hc
    have h2 : (statusJoin a (statusJoin b c)).status = .accepted := by
      rw [statusJoin_eq_accepted_iff, statusJoin_eq_accepted_iff]
      exact hacc
    have ht : (statusJoin (statusJoin a b) c).updatedAt = (statusJoin a (statusJoin b c)).updatedAt := by
      rw [statusJoin_updatedAt, statusJoin_updatedAt, statusJoin_updatedAt, statusJoin_updatedAt]
      exact nat_max_assoc a.updatedAt b.updatedAt c.updatedAt
    cases hL : statusJoin (statusJoin a b) c with | mk sL tL =>
    cases hR : statusJoin a (statusJoin b c) with | mk sR tR =>
    rw [hL] at h1 ht
    rw [hR] at h2 ht
    simp only at h1 h2 ht
    subst h1; subst h2; subst ht; rfl
  · have hna : a.status ≠ .accepted := fun h => hacc (Or.inl h)
    have hnb : b.status ≠ .accepted := fun h => hacc (Or.inr (Or.inl h))
    have hnc : c.status ≠ .accepted := fun h => hacc (Or.inr (Or.inr h))
    have hnab : (statusJoin a b).status ≠ .accepted := by
      intro h
      rcases (statusJoin_eq_accepted_iff a b).mp h with ha | hb
      · exact hna ha
      · exact hnb hb
    have hnbc : (statusJoin b c).status ≠ .accepted := by
      intro h
      rcases (statusJoin_eq_accepted_iff b c).mp h with hb | hc
      · exact hnb hb
      · exact hnc hc
    rw [statusJoin_non_accepted (statusJoin a b) c hnab hnc]
    rw [statusJoin_non_accepted a (statusJoin b c) hna hnbc]
    rw [statusJoin_non_accepted a b hna hnb]
    rw [statusJoin_non_accepted b c hnb hnc]
    by_cases h1 : statusOrderKey a < statusOrderKey b <;>
    by_cases h2 : statusOrderKey b < statusOrderKey c <;>
    by_cases h3 : statusOrderKey a < statusOrderKey c <;>
    simp [h1, h2, h3]
    · omega
    · omega

/-- Reconciles `Bcp.nextThreadStatus`: a newer `needsClarification` (`t2 > t1`)
    supersedes an earlier `resubmitted` (`t1`) rather than being squashed. -/
theorem statusJoin_preserves_reclarification (t1 t2 : Timestamp) (hlt : t1 < t2) :
    statusJoin { status := .resubmitted, updatedAt := t1 }
               { status := .needsClarification, updatedAt := t2 } =
      { status := .needsClarification, updatedAt := t2 } := by
  dsimp only [Timestamp] at t1 t2 hlt
  unfold statusJoin statusOrderKey statusRank
  have hkey : t1 * 5 + 3 < t2 * 5 + 1 := by omega
  simp [hkey]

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
