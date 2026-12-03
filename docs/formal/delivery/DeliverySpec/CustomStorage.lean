import DeliverySpec.Basic

namespace CustomStorage

abbrev Account := Nat
abbrev BucketId := Nat
abbrev Digest := Nat

def sharedLimit : Nat := 10_000_000
def initialCustomLimit : Nat := 5_000_000_000
def maxCustomLimit : Nat := 10_000_000_000

structure Bucket where
  owner : Account
  active : Bool
  verifiedLarge : Bool
  providerLimit : Nat
  deriving DecidableEq

inductive Destination where
  | shared
  | custom (id : BucketId) (bucket : Bucket)
  deriving DecidableEq

def select (registry : BucketId → Option Bucket) (owner : Account)
    (requested defaultBucket : Option BucketId) : Option Destination :=
  match requested.orElse (fun _ => defaultBucket) with
  | none => some .shared
  | some id => do
    let bucket ← registry id
    if bucket.owner = owner ∧ bucket.active = true then
      some (.custom id bucket)
    else none

def fileLimit : Destination → Nat
  | .shared => sharedLimit
  | .custom _ bucket =>
    min bucket.providerLimit (if bucket.verifiedLarge then maxCustomLimit else initialCustomLimit)

def admit (destination : Destination) (plainBytes : Nat) : Bool :=
  decide (plainBytes ≤ fileLimit destination)

theorem custom_selection_requires_owner
    (registry : BucketId → Option Bucket) (actor : Account)
    (requested defaultBucket : Option BucketId) (id : BucketId) (bucket : Bucket)
    (h : select registry actor requested defaultBucket = some (.custom id bucket)) :
    bucket.owner = actor ∧ bucket.active = true := by
  unfold select at h
  split at h
  · simp at h
  · rename_i picked _
    cases hr : registry picked with
    | none => simp [hr] at h
    | some current =>
      by_cases ha : current.owner = actor ∧ current.active = true
      · simp [hr, ha] at h
        obtain ⟨_, rfl⟩ := h
        exact ha
      · simp [hr, ha] at h

theorem explicit_invalid_does_not_fallback (registry : BucketId → Option Bucket)
    (actor : Account) (id : BucketId) (defaultBucket : Option BucketId)
    (missing : registry id = none) :
    select registry actor (some id) defaultBucket = none := by
  simp [select, Option.orElse, missing]

theorem shared_limit_enforced (plainBytes : Nat) :
    admit .shared plainBytes = true ↔ plainBytes ≤ 10_000_000 := by
  change decide (plainBytes ≤ 10_000_000) = true ↔ plainBytes ≤ 10_000_000
  constructor
  · exact of_decide_eq_true
  · exact decide_eq_true

theorem custom_limits_enforced (id : BucketId) (bucket : Bucket) (plainBytes : Nat)
    (h : admit (.custom id bucket) plainBytes = true) :
    plainBytes ≤ bucket.providerLimit ∧
      plainBytes ≤ (if bucket.verifiedLarge then 10_000_000_000 else 5_000_000_000) := by
  simpa [admit, fileLimit, maxCustomLimit, initialCustomLimit, Nat.le_min] using h

inductive StorageRoute where
  | shared
  | custom (id : BucketId)
  deriving DecidableEq

def storageRoute : Destination → StorageRoute
  | .shared => .shared
  | .custom id _ => .custom id

structure Reservation where
  owner : Account
  destination : Destination
  blobId : Nat
  uploadId : Nat
  parts : Nat
  expiresAt : Nat
  deriving DecidableEq

def reserve (registry : BucketId → Option Bucket) (owner : Account)
    (requested defaultBucket : Option BucketId) (plainBytes blobId uploadId parts expiresAt : Nat) :
    Option Reservation := do
  let destination ← select registry owner requested defaultBucket
  if admit destination plainBytes then
    some ⟨owner, destination, blobId, uploadId, parts, expiresAt⟩
  else none

def downloadRoute (reservation : Reservation) (allowed : List Account) (actor : Account) :
    Option StorageRoute :=
  if actor = reservation.owner ∨ actor ∈ allowed then some (storageRoute reservation.destination)
  else none

theorem download_keeps_original_storage
    (reservation : Reservation) (allowed : List Account) (actor : Account) (route : StorageRoute)
    (h : downloadRoute reservation allowed actor = some route) :
    route = storageRoute reservation.destination ∧ (actor = reservation.owner ∨ actor ∈ allowed) := by
  unfold downloadRoute at h
  split at h
  · simp_all
  · simp at h

structure PartGrant where
  relay : Nat
  owner : Account
  blobId : Nat
  uploadId : Nat
  expiresAt : Nat
  deriving DecidableEq

inductive Operation where
  | signPart | complete | abort | configure
  deriving DecidableEq

def authorized (verified : Bool) (grant : PartGrant) (reservation : Reservation)
    (relay now number : Nat) (operation : Operation) : Bool :=
  verified && decide (operation = .signPart ∧ grant.relay = relay ∧
    grant.owner = reservation.owner ∧ grant.blobId = reservation.blobId ∧
    grant.uploadId = reservation.uploadId ∧ now < min grant.expiresAt reservation.expiresAt ∧
    1 ≤ number ∧ number ≤ reservation.parts)

theorem part_grant_is_scoped
    (verified : Bool) (grant : PartGrant) (reservation : Reservation)
    (relay now number : Nat) (operation : Operation)
    (h : authorized verified grant reservation relay now number operation = true) :
    verified = true ∧ operation = .signPart ∧ grant.relay = relay ∧
      grant.owner = reservation.owner ∧ grant.blobId = reservation.blobId ∧
      grant.uploadId = reservation.uploadId ∧ now < min grant.expiresAt reservation.expiresAt ∧
      1 ≤ number ∧ number ≤ reservation.parts := by
  simpa [authorized] using h

def recordPart (prior : Option Digest) (digest : Digest) : Option Digest :=
  match prior with
  | none => some digest
  | some original => if original = digest then some original else none

theorem retry_cannot_replace_part (original digest accepted : Digest)
    (h : recordPart (some original) digest = some accepted) :
    digest = original ∧ accepted = original := by
  by_cases same : digest = original
  · subst digest
    have eq : original = accepted := by simpa [recordPart] using h
    exact ⟨rfl, eq.symm⟩
  · simp [recordPart, Ne.symm same] at h

theorem retry_same_part (digest : Digest) : recordPart (some digest) digest = some digest := by
  simp [recordPart]

def reserveBytes (used capacity bytes : Nat) : Option Nat :=
  if used + bytes ≤ capacity then some (used + bytes) else none

theorem reservation_preserves_capacity (used capacity bytes newUsed : Nat)
    (h : reserveBytes used capacity bytes = some newUsed) :
    newUsed = used + bytes ∧ newUsed ≤ capacity := by
  unfold reserveBytes at h
  split at h
  · simp_all
  · simp at h

inductive Phase where
  | receiving | published | released
  deriving DecidableEq

def complete (phase : Phase) (allParts stored : Bool) : Option Phase :=
  if phase = .receiving ∧ allParts = true ∧ stored = true then some .published else none

theorem publish_requires_storage_commit (phase : Phase) (parts stored : Bool)
    (h : complete phase parts stored = some .published) :
    phase = .receiving ∧ parts = true ∧ stored = true := by
  unfold complete at h
  split at h
  · assumption
  · simp at h

def release (phase : Phase) : Phase × Bool :=
  (.released, decide (phase ≠ .released))

theorem release_at_most_once (phase : Phase) :
    (release (release phase).1).2 = false := by
  simp [release]

/-- Each wire frame contributes exactly one 16-byte authentication tag. -/
theorem ciphertext_byte_count (plainSizes : List Nat) :
    ((plainSizes.map (fun bytes => bytes + 16)).sum) =
      plainSizes.sum + 16 * plainSizes.length := by
  induction plainSizes with
  | nil => simp
  | cons head tail ih =>
    simp [ih, Nat.mul_succ]
    omega

/-- An empty source still transmits a frame that authenticates the document ID. -/
theorem empty_ciphertext_has_tag :
    (([0] : List Nat).map (fun bytes => bytes + 16)).sum = 16 := by
  decide

end CustomStorage
