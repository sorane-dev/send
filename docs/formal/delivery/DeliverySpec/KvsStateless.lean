/-
  Distributed Document Delivery v2 — Immutable KVS Backend, Claim Check,
  Read-Time TTL, Per-Bucket CC Dedup, and TEE Attestation Binding Verification.

  Models the 5-cloud lowest-common-denominator `KvBackend` + `ObjectStore`
  contract (Google Firestore, AWS DynamoDB, Sakura Valkey Lua, OCI NoSQL,
  Azure Cosmos DB + Azure Blob Storage) and proves:
    1. Read-time TTL liveness and observational equivalence with lazy native cloud TTL GC
    2. CAS revision monotonicity, stale-revision rejection, and concurrent lost-update prevention
    3. At-most-once atomic challenge consumption (`get_and_delete`) across stateless replicas
    4. Bounded atomic counter invariant (inbox cap, blob owner quota, rate limits)
    5. Claim Check referential integrity (write-object-before-KVS-commit) and exact payload recovery
    6. Per-bucket CC envelope deduplication isolation (no cross-bucket collision)
    7. TEE Remote Attestation `report_data` binding to `(relayIssuerDid, nonce)`
-/
import DeliverySpec.Basic

namespace DeliverySpec.KvsStateless

/-- Composite KVS key `(pk, sk)`. -/
structure KvKey where
  pk : String
  sk : String
  deriving DecidableEq, Repr

/-- Stored KVS record with monotonic revision and optional millisecond expiry. -/
structure KvEntry where
  rev : Nat
  val : String
  expiresAt : Option Timestamp
  deriving DecidableEq, Repr

abbrev KvMap := KvKey → Option KvEntry

/-- Read-time liveness predicate: an entry is live iff it has no expiry or `now < exp`. -/
def isLive (e : KvEntry) (now : Timestamp) : Bool :=
  match e.expiresAt with
  | none => true
  | some exp => decide (now < exp)

/-- Read-time filtered KVS lookup (`KvBackend.get`). -/
def kvGet (m : KvMap) (k : KvKey) (now : Timestamp) : Option KvEntry :=
  match m k with
  | none => none
  | some e => if isLive e now then some e else none

/-- Physical cloud background TTL sweep (e.g. Firestore `expireAt`, DynamoDB `ttl`, Cosmos `ttl`). -/
def kvPhysicalGc (m : KvMap) (k : KvKey) (now : Timestamp) : KvMap :=
  match m k with
  | some e =>
    if isLive e now then m
    else fun x => if x == k then none else m x
  | none => m

/-- Atomic conditional insert (`KvBackend.put_if_absent`). Overwrites expired tombstones. -/
def kvPutIfAbsent (m : KvMap) (k : KvKey) (val : String) (now : Timestamp)
    (exp : Option Timestamp) : Bool × KvMap :=
  match kvGet m k now with
  | some _ => (false, m)
  | none =>
    let entry : KvEntry := { rev := 1, val := val, expiresAt := exp }
    (true, fun x => if x == k then some entry else m x)

/-- Optimistic concurrency update (`KvBackend.compare_and_swap`). -/
def kvCompareAndSwap (m : KvMap) (k : KvKey) (expectedRev : Nat) (val : String)
    (now : Timestamp) (exp : Option Timestamp) : Bool × KvMap :=
  if expectedRev == 0 then
    kvPutIfAbsent m k val now exp
  else
    match kvGet m k now with
    | none => (false, m)
    | some cur =>
      if cur.rev == expectedRev then
        let entry : KvEntry := { rev := expectedRev + 1, val := val, expiresAt := exp }
        (true, fun x => if x == k then some entry else m x)
      else
        (false, m)

/-- Atomic consume (`KvBackend.get_and_delete`): removes the key and returns it only if live. -/
def kvGetAndDelete (m : KvMap) (k : KvKey) (now : Timestamp) : Option KvEntry × KvMap :=
  let live := kvGet m k now
  (live, fun x => if x == k then none else m x)

-- ============================================================================
-- 1. Read-Time TTL & Lazy Native Cloud GC Invariants
-- ============================================================================

/-- `kvGet` never returns an entry whose `expiresAt ≤ now`, even before cloud TTL GC runs. -/
theorem kvGet_never_returns_expired (m : KvMap) (k : KvKey) (now : Timestamp)
    (e : KvEntry) (h : kvGet m k now = some e) :
    match e.expiresAt with
    | none => True
    | some exp => now < exp := by
  unfold kvGet at h
  cases hm : m k with
  | none => simp [hm] at h
  | some raw =>
    simp [hm] at h
    cases hlive : isLive raw now with
    | false => simp [hlive] at h
    | true =>
      simp [hlive] at h
      subst h
      unfold isLive at hlive
      cases hexp : raw.expiresAt with
      | none => trivial
      | some exp =>
        simp [hexp] at hlive
        exact hlive

/-- Physical background TTL deletion of an expired entry is observationally invisible
    to reads at any later timestamp `t ≥ now`. -/
theorem kvGet_invariant_under_physical_ttl_gc (m : KvMap) (k target : KvKey)
    (now t : Timestamp) (hle : now ≤ t) :
    kvGet (kvPhysicalGc m k now) target t = kvGet m target t := by
  unfold kvPhysicalGc
  cases hmk : m k with
  | none => rfl
  | some e =>
    cases hlive : isLive e now with
    | true => simp [hlive]
    | false =>
      simp only [hlive, Bool.false_eq_true, ↓reduceIte]
      by_cases hEq : target == k
      · have htk : target = k := beq_iff_eq.mp hEq
        subst htk
        unfold kvGet
        simp only [beq_self_eq_true, ↓reduceIte, hmk]
        unfold isLive at hlive ⊢
        cases hexp : e.expiresAt with
        | none => simp [hexp] at hlive
        | some exp =>
          simp [hexp] at hlive
          have hnotlt : ¬ (t < exp) := Nat.not_lt.mpr (Nat.le_trans hlive hle)
          simp [hnotlt]
      · unfold kvGet
        simp [hEq]

/-- A live record strictly rejects `kvPutIfAbsent`, while an expired record allows re-insertion
    with fresh revision `1`. -/
theorem kvPutIfAbsent_respects_liveness (m : KvMap) (k : KvKey) (val : String)
    (now : Timestamp) (exp : Option Timestamp) :
    (kvGet m k now ≠ none → kvPutIfAbsent m k val now exp = (false, m)) ∧
    (kvGet m k now = none → (kvPutIfAbsent m k val now exp).1 = true) := by
  constructor
  · intro hsome
    unfold kvPutIfAbsent
    cases hg : kvGet m k now with
    | none => exact absurd hg hsome
    | some _ => rfl
  · intro hnone
    unfold kvPutIfAbsent
    simp [hnone]

-- ============================================================================
-- 2. CAS Monotonicity, Lost-Update Prevention & At-Most-Once Challenge Consume
-- ============================================================================

/-- Successful CAS on an existing live entry (`expectedRev > 0`) strictly advances revision
    to `expectedRev + 1` and matches `cur.rev = expectedRev`. -/
theorem kvCas_strictly_monotone_rev (m m' : KvMap) (k : KvKey) (expectedRev : Nat)
    (val : String) (now : Timestamp) (exp : Option Timestamp)
    (hpos : expectedRev > 0)
    (hcas : kvCompareAndSwap m k expectedRev val now exp = (true, m')) :
    ∃ cur, kvGet m k now = some cur ∧ cur.rev = expectedRev ∧
      m' k = some { rev := expectedRev + 1, val := val, expiresAt := exp } := by
  unfold kvCompareAndSwap at hcas
  have hne0 : (expectedRev == 0) = false := by
    cases expectedRev with
    | zero => omega
    | succ _ => rfl
  simp only [hne0, Bool.false_eq_true, ↓reduceIte] at hcas
  cases hg : kvGet m k now with
  | none => simp [hg] at hcas
  | some cur =>
    simp only [hg] at hcas
    cases hrev : (cur.rev == expectedRev) with
    | false => simp [hrev] at hcas
    | true =>
      simp only [hrev, ↓reduceIte, Prod.mk.injEq, true_and] at hcas
      refine ⟨cur, rfl, beq_iff_eq.mp hrev, ?_⟩
      rw [← hcas]
      simp

/-- Two stateless replicas racing on the same `expectedRev > 0` cannot both succeed:
    after Replica A commits `expectedRev → expectedRev + 1`, Replica B's CAS with the
    stale `expectedRev` MUST fail and leave Replica A's state intact. -/
theorem kvCas_prevents_concurrent_lost_update (m m1 m2 : KvMap) (k : KvKey)
    (expectedRev : Nat) (val1 val2 : String) (now : Timestamp)
    (exp1 exp2 : Option Timestamp)
    (hpos : expectedRev > 0)
    (h1 : kvCompareAndSwap m k expectedRev val1 now exp1 = (true, m1))
    (h2 : kvCompareAndSwap m1 k expectedRev val2 now exp2 = (ok2, m2)) :
    ok2 = false ∧ m2 = m1 := by
  obtain ⟨_, _, _, hm1k⟩ := kvCas_strictly_monotone_rev m m1 k expectedRev val1 now exp1 hpos h1
  unfold kvCompareAndSwap at h2
  have hne0 : (expectedRev == 0) = false := by
    cases expectedRev with
    | zero => omega
    | succ _ => rfl
  simp only [hne0, Bool.false_eq_true, ↓reduceIte] at h2
  unfold kvGet at h2
  rw [hm1k] at h2
  cases hlive : isLive { rev := expectedRev + 1, val := val1, expiresAt := exp1 } now with
  | false =>
    simp [hlive] at h2
    exact ⟨h2.1, h2.2.symm⟩
  | true =>
    have hneq : (expectedRev + 1 == expectedRev) = false := by
      apply beq_false_of_ne
      omega
    simp [hlive, hneq] at h2
    exact ⟨h2.1, h2.2.symm⟩

/-- Atomic `kvGetAndDelete` guarantees at-most-once consumption (e.g. one-time auth challenges):
    if Replica A calls `kvGetAndDelete`, any subsequent `kvGetAndDelete` by Replica B on the
    resulting state returns `none`. -/
theorem kvGetAndDelete_at_most_once (m m1 m2 : KvMap) (k : KvKey) (now1 now2 : Timestamp)
    (res1 res2 : Option KvEntry)
    (h1 : kvGetAndDelete m k now1 = (res1, m1))
    (h2 : kvGetAndDelete m1 k now2 = (res2, m2)) :
    res2 = none := by
  unfold kvGetAndDelete at h1 h2
  have hm1 : m1 = (fun x => if x == k then none else m x) := (Prod.mk.inj h1).2.symm
  have hres2 : res2 = kvGet m1 k now2 := (Prod.mk.inj h2).1.symm
  rw [hres2, hm1]
  unfold kvGet
  simp

-- ============================================================================
-- 3. Bounded Atomic Counter Invariant (Inbox Cap / Blob Quota / Rate Limit)
-- ============================================================================

structure CounterState where
  counters : KvKey → Int
  minBound : Int
  maxBound : Int

def counterApplyAdd (s : CounterState) (k : KvKey) (delta : Int) : Option Int × CounterState :=
  let next := s.counters k + delta
  if s.minBound ≤ next ∧ next ≤ s.maxBound then
    (some next, { s with counters := fun x => if x == k then next else s.counters x })
  else
    (none, s)

def CounterBoundsInvariant (s : CounterState) : Prop :=
  ∀ k, s.minBound ≤ s.counters k ∧ s.counters k ≤ s.maxBound

theorem kvAtomicAddBounded_preserves_bounds (s s' : CounterState) (k : KvKey) (delta : Int)
    (res : Option Int)
    (hinv : CounterBoundsInvariant s)
    (hstep : counterApplyAdd s k delta = (res, s')) :
    CounterBoundsInvariant s' := by
  unfold counterApplyAdd at hstep
  by_cases hok : s.minBound ≤ s.counters k + delta ∧ s.counters k + delta ≤ s.maxBound
  · simp [hok] at hstep
    rw [← hstep.2]
    intro x
    by_cases hxk : x = k
    · simp [hxk, hok]
    · simp [hxk]
      exact hinv x
  · simp [hok] at hstep
    rw [← hstep.2]
    exact hinv

-- ============================================================================
-- 4. Claim Check Offload Safety & Per-Bucket CC Envelope Deduplication
-- ============================================================================

abbrev ObjectKey := String
abbrev PayloadBytes := List Nat

inductive StoredEnvelopeBody where
  | inline (bytes : PayloadBytes)
  | offloaded (storageKey : ObjectKey) (byteLength : Nat)
  deriving DecidableEq, Repr

structure InboxRecord where
  bucket : KeyHash
  envelopeId : EnvelopeId
  body : StoredEnvelopeBody
  deriving DecidableEq, Repr

/-- Composite inbox key `(bucket, envelopeId)` enforces per-bucket CC deduplication. -/
abbrev BucketEnvKey := KeyHash × EnvelopeId

structure ClaimCheckState where
  inlineMaxBytes : Nat
  inbox : BucketEnvKey → Option InboxRecord
  objects : ObjectKey → Option PayloadBytes

/-- Claim Check invariant:
    (a) Every inline envelope respects `bytes.length ≤ inlineMaxBytes` (KVS item size cap).
    (b) Every offloaded envelope has its exact ciphertext present in `ObjectStore`. -/
def ClaimCheckInvariant (s : ClaimCheckState) : Prop :=
  ∀ key record, s.inbox key = some record →
    match record.body with
    | .inline bytes => bytes.length ≤ s.inlineMaxBytes
    | .offloaded objKey _ => ∃ bytes, s.objects objKey = some bytes

/-- Object key derivation scoped by `(bucket, envelopeId)` prevents cross-bucket overwrite. -/
def envelopeObjectKey (bucket : KeyHash) (envId : EnvelopeId) : ObjectKey :=
  s!"envelopes/{bucket}/{envId}"

/-- Claim Check submit:
    - Rejects duplicate `(bucket, envelopeId)`
    - Stores inline iff `bytes.length ≤ inlineMaxBytes`
    - Otherwise writes `ObjectStore` BEFORE committing the KVS pointer. -/
def submitClaimCheck (s : ClaimCheckState) (bucket : KeyHash) (envId : EnvelopeId)
    (bytes : PayloadBytes) : Bool × ClaimCheckState :=
  let key : BucketEnvKey := (bucket, envId)
  match s.inbox key with
  | some _ => (false, s)
  | none =>
    if bytes.length ≤ s.inlineMaxBytes then
      let record : InboxRecord := { bucket := bucket, envelopeId := envId, body := .inline bytes }
      (true, { s with inbox := fun k => if k == key then some record else s.inbox k })
    else
      let objKey := envelopeObjectKey bucket envId
      let record : InboxRecord :=
        { bucket := bucket, envelopeId := envId, body := .offloaded objKey bytes.length }
      let nextObjects : ObjectKey → Option PayloadBytes :=
        fun ok => if ok == objKey then some bytes else s.objects ok
      let nextInbox : BucketEnvKey → Option InboxRecord :=
        fun k => if k == key then some record else s.inbox k
      (true, { s with inbox := nextInbox, objects := nextObjects })

/-- Read an inbox item transparently resolving inline vs offloaded Claim Check payloads. -/
def readClaimCheckPayload (s : ClaimCheckState) (bucket : KeyHash) (envId : EnvelopeId) :
    Option PayloadBytes :=
  match s.inbox (bucket, envId) with
  | none => none
  | some record =>
    match record.body with
    | .inline bytes => some bytes
    | .offloaded objKey _ => s.objects objKey

/-- Submit preserves `ClaimCheckInvariant` for both inline and offloaded payloads. -/
theorem submitClaimCheck_preserves_invariant (s s' : ClaimCheckState) (bucket : KeyHash)
    (envId : EnvelopeId) (bytes : PayloadBytes) (ok : Bool)
    (hinv : ClaimCheckInvariant s)
    (hsub : submitClaimCheck s bucket envId bytes = (ok, s')) :
    ClaimCheckInvariant s' := by
  unfold submitClaimCheck at hsub
  cases hcur : s.inbox (bucket, envId) with
  | some _ =>
    simp only [hcur, Prod.mk.injEq] at hsub
    rw [← hsub.2]
    exact hinv
  | none =>
    simp only [hcur] at hsub
    by_cases hsmall : bytes.length ≤ s.inlineMaxBytes
    · simp only [hsmall, ↓reduceIte, Prod.mk.injEq] at hsub
      rw [← hsub.2]
      intro k record hk
      by_cases hkeq : k == (bucket, envId)
      · simp [hkeq] at hk
        subst hk
        exact hsmall
      · simp [hkeq] at hk
        exact hinv k record hk
    · simp only [hsmall, ↓reduceIte, Prod.mk.injEq] at hsub
      rw [← hsub.2]
      intro k record hk
      by_cases hkeq : k == (bucket, envId)
      · simp [hkeq] at hk
        subst hk
        exact ⟨bytes, by simp⟩
      · simp [hkeq] at hk
        have prev := hinv k record hk
        cases hbody : record.body with
        | inline b =>
          simpa [hbody] using prev
        | offloaded objKey len =>
          simp only [hbody] at prev
          by_cases hob : objKey == envelopeObjectKey bucket envId
          · exact ⟨bytes, by simp [hob]⟩
          · obtain ⟨oldBytes, hold⟩ := prev
            exact ⟨oldBytes, by simp [hob, hold]⟩

/-- Immediately after a successful `submitClaimCheck` (inline OR offloaded), reading the
    inbox recovers the exact original ciphertext bytes. -/
theorem submitClaimCheck_recovers_exact_payload (s s' : ClaimCheckState) (bucket : KeyHash)
    (envId : EnvelopeId) (bytes : PayloadBytes)
    (hsub : submitClaimCheck s bucket envId bytes = (true, s')) :
    readClaimCheckPayload s' bucket envId = some bytes := by
  unfold submitClaimCheck at hsub
  cases hcur : s.inbox (bucket, envId) with
  | some _ => simp [hcur] at hsub
  | none =>
    simp only [hcur] at hsub
    by_cases hsmall : bytes.length ≤ s.inlineMaxBytes
    · simp only [hsmall, ↓reduceIte, Prod.mk.injEq, true_and] at hsub
      rw [← hsub]
      unfold readClaimCheckPayload
      simp
    · simp only [hsmall, ↓reduceIte, Prod.mk.injEq, true_and] at hsub
      rw [← hsub]
      unfold readClaimCheckPayload
      simp

/-- Per-bucket CC deduplication: delivering the same `envelopeId` to two distinct buckets
    `b1 ≠ b2` on the same relay accepts BOTH without colliding, while re-delivering to `b1`
    is detected as a duplicate (`false`). -/
theorem cc_envelope_same_id_distinct_buckets_no_collision (s s1 s2 : ClaimCheckState)
    (b1 b2 : KeyHash) (envId : EnvelopeId) (bytes : PayloadBytes)
    (hne : b1 ≠ b2)
    (hEmpty1 : s.inbox (b1, envId) = none)
    (hEmpty2 : s.inbox (b2, envId) = none)
    (h1 : submitClaimCheck s b1 envId bytes = (ok1, s1))
    (h2 : submitClaimCheck s1 b2 envId bytes = (ok2, s2)) :
    ok1 = true ∧ ok2 = true ∧ (submitClaimCheck s1 b1 envId bytes).1 = false := by
  have hkeyne : ((b2, envId) == (b1, envId)) = false := by
    apply beq_false_of_ne
    intro heq
    exact hne (Prod.mk.inj heq).1.symm
  unfold submitClaimCheck at h1
  simp only [hEmpty1] at h1
  by_cases hsmall : bytes.length ≤ s.inlineMaxBytes
  · simp only [hsmall, ↓reduceIte, Prod.mk.injEq] at h1
    obtain ⟨hok1, hs1⟩ := h1
    subst hok1
    subst hs1
    refine ⟨rfl, ?_, ?_⟩
    · unfold submitClaimCheck at h2
      simp only [hkeyne, Bool.false_eq_true, ↓reduceIte, hEmpty2, hsmall, Prod.mk.injEq] at h2
      exact h2.1.symm
    · unfold submitClaimCheck
      simp
  · simp only [hsmall, ↓reduceIte, Prod.mk.injEq] at h1
    obtain ⟨hok1, hs1⟩ := h1
    subst hok1
    subst hs1
    refine ⟨rfl, ?_, ?_⟩
    · unfold submitClaimCheck at h2
      simp only [hkeyne, Bool.false_eq_true, ↓reduceIte, hEmpty2, hsmall, Prod.mk.injEq] at h2
      exact h2.1.symm
    · unfold submitClaimCheck
      simp

-- ============================================================================
-- 5. Delimiter-Aware Key / Hash Framing & TEE Remote Attestation `report_data`
-- ============================================================================

/-- Concrete 32-byte digest representation (`SHA-256` output = 32 octets). -/
structure Digest32 where
  bytes : PayloadBytes
  len_eq : bytes.length = 32

/-- ASCII `':'` (`0x3a = 58`) delimiter used in `crates/send-relay-core/src/tee.rs`. -/
def colonByte : Nat := 58

/-- ASCII `'/'` (`0x2f = 47`) delimiter used in Claim Check object keys (`envelopes/<bucket>/<envId>`). -/
def slashByte : Nat := 47

/-- Domain prefix bytes for `"sorane.relay.attestation.v1"`. -/
def attestationDomainBytes : PayloadBytes :=
  [115, 111, 114, 97, 110, 101, 46, 114, 101, 108, 97, 121, 46,
   97, 116, 116, 101, 115, 116, 97, 116, 105, 111, 110, 46, 118, 49]

/-- Exact serialized SHA-256 preimage matching `tee.rs::compute_attestation_report_data`:
    `ATTESTATION_DOMAIN || ":" || relay_issuer_did || ":" || nonce`. -/
def attestationPreimage (relayIssuerDid nonce : PayloadBytes) : PayloadBytes :=
  (attestationDomainBytes ++ [colonByte]) ++ (relayIssuerDid ++ (colonByte :: nonce))

/-- Byte-level Claim Check object key: `"envelopes/" || bucket || "/" || envId`. -/
def envelopeObjectKeyBytes (bucket envId : PayloadBytes) : PayloadBytes :=
  [101, 110, 118, 101, 108, 111, 112, 101, 115, slashByte] ++ (bucket ++ (slashByte :: envId))

private theorem list_append_left_cancel {α : Type} :
    ∀ (p l1 l2 : List α), p ++ l1 = p ++ l2 → l1 = l2
  | [], _, _, h => h
  | _ :: ps, l1, l2, h =>
    list_append_left_cancel ps l1 l2 (List.cons.inj h).2

private theorem list_append_delim_inj {α : Type} (sep : α)
    (l1 r1 l2 r2 : List α)
    (h1 : sep ∉ r1) (h2 : sep ∉ r2)
    (heq : l1 ++ (sep :: r1) = l2 ++ (sep :: r2)) :
    l1 = l2 ∧ r1 = r2 := by
  induction l1 generalizing l2 with
  | nil =>
    cases l2 with
    | nil =>
      exact ⟨rfl, (List.cons.inj heq).2⟩
    | cons b bs =>
      have htail : r1 = bs ++ (sep :: r2) := (List.cons.inj heq).2
      have hmem : sep ∈ r1 := by rw [htail]; simp
      exact False.elim (h1 hmem)
  | cons a as ih =>
    cases l2 with
    | nil =>
      have htail : as ++ (sep :: r1) = r2 := (List.cons.inj heq).2
      have hmem : sep ∈ r2 := by rw [← htail]; simp
      exact False.elim (h2 hmem)
    | cons b bs =>
      have hab : a = b := (List.cons.inj heq).1
      have htail : as ++ (sep :: r1) = bs ++ (sep :: r2) := (List.cons.inj heq).2
      subst hab
      obtain ⟨hl, hr⟩ := ih bs htail
      subst hl
      exact ⟨rfl, hr⟩

/-- When `envId` is delimiter-free (`'/' ∉ envId`, e.g. 64-hex SHA-256),
    `envelopeObjectKeyBytes` is injective on `(bucket, envId)`. -/
theorem envelopeObjectKeyBytes_injective
    (b1 b2 e1 e2 : PayloadBytes)
    (h1 : slashByte ∉ e1) (h2 : slashByte ∉ e2)
    (hEq : envelopeObjectKeyBytes b1 e1 = envelopeObjectKeyBytes b2 e2) :
    b1 = b2 ∧ e1 = e2 := by
  unfold envelopeObjectKeyBytes at hEq
  have hTail := list_append_left_cancel _ _ _ hEq
  exact list_append_delim_inj slashByte b1 e1 b2 e2 h1 h2 hTail

/-- Under a collision-resistant 32-byte hash `H : PayloadBytes → Digest32`, a matching hardware
    TEE `report_data` digest over `ATTESTATION_DOMAIN || ":" || relay_issuer_did || ":" || nonce`
    uniquely binds BOTH `relay_issuer_did` (even though DIDs contain `":"`) and `nonce`,
    provided the caller nonce is delimiter-free (`colonByte ∉ nonce`, e.g. base64url/hex). -/
theorem tee_report_data_binds_issuer_and_nonce
    (H : PayloadBytes → Digest32)
    (hCR : ∀ a b, H a = H b → a = b)
    (did1 did2 nonce1 nonce2 : PayloadBytes)
    (hNonce1 : colonByte ∉ nonce1)
    (hNonce2 : colonByte ∉ nonce2)
    (hEq : H (attestationPreimage did1 nonce1) = H (attestationPreimage did2 nonce2)) :
    did1 = did2 ∧ nonce1 = nonce2 := by
  have hPre := hCR _ _ hEq
  unfold attestationPreimage at hPre
  have hTail := list_append_left_cancel _ _ _ hPre
  exact list_append_delim_inj colonByte did1 nonce1 did2 nonce2 hNonce1 hNonce2 hTail

end DeliverySpec.KvsStateless
