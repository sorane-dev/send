/-
  Distributed Document Delivery v2 — Concurrent Interleaving & Split-Phase TOCTOU Analysis

  Modeling boundary (Assumptions vs Proofs):
    - Section 1 (`applyStep` / `Reachable`) assumes each storage step executes atomically
      (e.g., Cloudflare Durable Object single-threaded turn, SQLite transaction, or KVS
      CAS / Valkey Lua script) and proves that arbitrary interleavings of:
        1. Blob PUT + pruneExpired preserve per-key quota (`concurrent_blob_quota_invariant`)
        2. Thread addParticipant preserves participant cap <= 16 (`concurrent_thread_cap_invariant`)
        3. TOFU Vault updates preserve pinned DID immutability (`concurrent_tofu_did_invariant`)
    - Section 2 explicitly models a split read-then-write (TOCTOU) window and proves BOTH:
        4. An unguarded split read/write CAN violate quota (`unguarded_toctou_can_violate_quota`)
        5. A CAS-guarded split read/write preserves quota (`cas_guarded_split_put_preserves_quota`)
-/
import DeliverySpec.Basic
import DeliverySpec.Bcp
import DeliverySpec.Trace

namespace DeliverySpec.Concurrency

open DeliverySpec.Bcp
open DeliverySpec.Trace

/-- Extended BlobStore state with expiration timestamps for concurrent prune + put. -/
structure TimedBlobEntry where
  size : Nat
  owner : KeyHash
  recipients : List KeyHash
  expiresAt : Timestamp
  deriving DecidableEq, Repr

structure ConcurrentState where
  blobs : BlobId → Option TimedBlobEntry
  ownerBytes : KeyHash → Nat
  threads : String → Option ThreadRecord
  vault : String → Option PinnedEntry
  maxOwnerBytes : Nat

inductive Step where
  | putBlob (id : BlobId) (size : Nat) (owner : KeyHash) (recipients : List KeyHash) (exp : Timestamp)
  | pruneBlob (id : BlobId) (now : Timestamp)
  | addThreadParticipant (threadId : String) (p : KeyHash)
  | pinVault (aliasKey : String) (incoming : PinnedEntry)

def applyStep (s : ConcurrentState) : Step → ConcurrentState
  | .putBlob id size owner recipients exp =>
    match s.blobs id with
    | some _ => s
    | none =>
      let used := s.ownerBytes owner
      if used + size > s.maxOwnerBytes then s
      else
        let entry : TimedBlobEntry := { size := size, owner := owner, recipients := recipients, expiresAt := exp }
        { s with
          blobs := fun bid => if bid == id then some entry else s.blobs bid
          ownerBytes := fun k => if k == owner then used + size else s.ownerBytes k }
  | .pruneBlob id now =>
    match s.blobs id with
    | none => s
    | some entry =>
      if entry.expiresAt ≤ now then
        { s with
          blobs := fun bid => if bid == id then none else s.blobs bid
          ownerBytes := fun k => if k == entry.owner then s.ownerBytes k - entry.size else s.ownerBytes k }
      else s
  | .addThreadParticipant tid p =>
    match s.threads tid with
    | none => s
    | some t =>
      match addParticipant t p with
      | none => s
      | some t' => { s with threads := fun x => if x == tid then some t' else s.threads x }
  | .pinVault aliasKey incoming =>
    match pinVault (s.vault aliasKey) incoming false with
    | .pinned entry => { s with vault := fun x => if x == aliasKey then some entry else s.vault x }
    | _ => s

inductive Reachable (init : ConcurrentState) : ConcurrentState → Prop where
  | refl : Reachable init init
  | step {s : ConcurrentState} (act : Step) : Reachable init s → Reachable init (applyStep s act)

def QuotaInvariant (s : ConcurrentState) : Prop :=
  ∀ k, s.ownerBytes k ≤ s.maxOwnerBytes

theorem applyStep_preserves_quota (s : ConcurrentState) (act : Step) (hinv : QuotaInvariant s) :
    QuotaInvariant (applyStep s act) := by
  cases act with
  | putBlob id size owner recipients exp =>
    dsimp only [applyStep]
    cases s.blobs id with
    | some _ => exact hinv
    | none =>
      dsimp only
      split
      · exact hinv
      · intro k
        by_cases hk : k == owner
        · simp [hk]; next hnotgt => omega
        · simp [hk]; exact hinv k
  | pruneBlob id now =>
    dsimp only [applyStep]
    cases s.blobs id with
    | none => exact hinv
    | some entry =>
      dsimp only
      split
      · intro k
        by_cases hk : k == entry.owner
        · have hkeq : k = entry.owner := beq_iff_eq.mp hk
          subst hkeq
          simp only [beq_self_eq_true, ↓reduceIte]
          have := hinv entry.owner
          omega
        · simp [hk]; exact hinv k
      · exact hinv
  | addThreadParticipant tid p =>
    dsimp only [applyStep]
    cases ht : s.threads tid with
    | none => exact hinv
    | some t =>
      simp only
      cases addParticipant t p <;> exact hinv
  | pinVault aliasKey incoming =>
    dsimp only [applyStep]
    cases pinVault (s.vault aliasKey) incoming false with
    | pinned _ => exact hinv
    | rejectedDidMismatch => exact hinv
    | rejectedSeqRollback => exact hinv
    | rejectedEquivocation => exact hinv

theorem concurrent_blob_quota_invariant (init s : ConcurrentState)
    (hinit : QuotaInvariant init) (hreach : Reachable init s) :
    QuotaInvariant s := by
  induction hreach with
  | refl => exact hinit
  | step act _ ih => exact applyStep_preserves_quota _ act ih

def ThreadCapInvariant (s : ConcurrentState) : Prop :=
  ∀ tid t, s.threads tid = some t → t.participants.length ≤ maxThreadParticipants

theorem applyStep_preserves_thread_cap (s : ConcurrentState) (act : Step) (hinv : ThreadCapInvariant s) :
    ThreadCapInvariant (applyStep s act) := by
  cases act with
  | putBlob id size owner recipients exp =>
    dsimp only [applyStep]
    cases s.blobs id with
    | some _ => exact hinv
    | none => dsimp only; split <;> exact hinv
  | pruneBlob id now =>
    dsimp only [applyStep]
    cases s.blobs id with
    | none => exact hinv
    | some _ => dsimp only; split <;> exact hinv
  | addThreadParticipant tid p =>
    dsimp only [applyStep]
    cases ht : s.threads tid with
    | none => exact hinv
    | some t =>
      dsimp only
      cases hadd : addParticipant t p with
      | none => exact hinv
      | some t' =>
        intro x tx hx
        by_cases hxeq : x == tid
        · simp [hxeq] at hx
          subst hx
          exact addParticipant_preserves_cap t t' p (hinv tid t ht) hadd
        · simp [hxeq] at hx
          exact hinv x tx hx
  | pinVault aliasKey incoming =>
    dsimp only [applyStep]
    cases pinVault (s.vault aliasKey) incoming false with
    | pinned _ => exact hinv
    | rejectedDidMismatch => exact hinv
    | rejectedSeqRollback => exact hinv
    | rejectedEquivocation => exact hinv

theorem concurrent_thread_cap_invariant (init s : ConcurrentState)
    (hinit : ThreadCapInvariant init) (hreach : Reachable init s) :
    ThreadCapInvariant s := by
  induction hreach with
  | refl => exact hinit
  | step act _ ih => exact applyStep_preserves_thread_cap _ act ih

theorem applyStep_preserves_pinned_did (s : ConcurrentState) (act : Step) (aliasKey : String)
    (prev : PinnedEntry) (hpinned : s.vault aliasKey = some prev) :
    ∃ cur, (applyStep s act).vault aliasKey = some cur ∧ cur.did = prev.did := by
  cases act with
  | putBlob id size owner recipients exp =>
    refine ⟨prev, ?_, rfl⟩
    dsimp only [applyStep]
    cases s.blobs id with
    | some _ => exact hpinned
    | none => dsimp only; split <;> exact hpinned
  | pruneBlob id now =>
    refine ⟨prev, ?_, rfl⟩
    dsimp only [applyStep]
    cases s.blobs id with
    | none => exact hpinned
    | some _ => dsimp only; split <;> exact hpinned
  | addThreadParticipant tid p =>
    refine ⟨prev, ?_, rfl⟩
    dsimp only [applyStep]
    cases s.threads tid with
    | none => exact hpinned
    | some t =>
      dsimp only
      cases addParticipant t p with
      | none => exact hpinned
      | some _ => exact hpinned
  | pinVault ak incoming =>
    dsimp only [applyStep]
    by_cases hak : ak == aliasKey
    · have heq : ak = aliasKey := beq_iff_eq.mp hak
      subst heq
      cases hres : pinVault (s.vault ak) incoming false with
      | pinned entry =>
        refine ⟨entry, ?_, ?_⟩
        · simp
        · rw [hpinned] at hres
          unfold pinVault at hres
          by_cases hdid : prev.did ≠ incoming.did
          · simp [hdid] at hres
          · have hsame : prev.did = incoming.did := Classical.not_not.mp hdid
            simp [hsame] at hres
            split at hres
            · cases hres
            · split at hres
              · cases hres
              · cases hres; exact hsame.symm
      | rejectedDidMismatch => exact ⟨prev, hpinned, rfl⟩
      | rejectedSeqRollback => exact ⟨prev, hpinned, rfl⟩
      | rejectedEquivocation => exact ⟨prev, hpinned, rfl⟩
    · have hne : aliasKey ≠ ak := fun h => hak (beq_iff_eq.mpr h.symm)
      refine ⟨prev, ?_, rfl⟩
      cases pinVault (s.vault ak) incoming false with
      | pinned _ => simp [hpinned, hne]
      | rejectedDidMismatch => exact hpinned
      | rejectedSeqRollback => exact hpinned
      | rejectedEquivocation => exact hpinned

theorem concurrent_tofu_did_invariant (init s : ConcurrentState) (aliasKey : String)
    (prev : PinnedEntry) (hinit : init.vault aliasKey = some prev) (hreach : Reachable init s) :
    ∃ cur, s.vault aliasKey = some cur ∧ cur.did = prev.did := by
  induction hreach with
  | refl => exact ⟨prev, hinit, rfl⟩
  | step act _ ih =>
    rcases ih with ⟨cur, hcur, hdid⟩
    rcases applyStep_preserves_pinned_did _ act aliasKey cur hcur with ⟨cur', hcur', hdid'⟩
    exact ⟨cur', hcur', hdid'.trans hdid⟩

-- ============================================================================
-- Section 2: Explicit Split-Phase TOCTOU Window (Unguarded vs CAS-Guarded)
-- ============================================================================

/-- Split-phase blind commit that skips re-checking quota at write time (classic TOCTOU bug). -/
def commitBlindAddSplitPut (s : ConcurrentState) (id : BlobId) (size : Nat)
    (owner : KeyHash) (recipients : List KeyHash) (exp : Timestamp) : ConcurrentState :=
  { s with
    blobs := fun bid =>
      if bid == id then some { size := size, owner := owner, recipients := recipients, expiresAt := exp }
      else s.blobs bid
    ownerBytes := fun k => if k == owner then s.ownerBytes k + size else s.ownerBytes k }

/-- Counterexample proving why atomic transactions / KVS CAS are required:
    if two concurrent PUTs of size 6 both pass an early check against `maxOwnerBytes = 10`
    and commit without re-validating the current state, `QuotaInvariant` is violated (`12 > 10`). -/
theorem unguarded_toctou_can_violate_quota :
    ∃ (init s1 s2 : ConcurrentState) (owner : KeyHash),
      QuotaInvariant init ∧
      init.ownerBytes owner + 6 ≤ init.maxOwnerBytes ∧
      s1 = applyStep init (.putBlob "b1" 6 owner [] 100) ∧
      s2 = commitBlindAddSplitPut s1 "b2" 6 owner [] 100 ∧
      ¬ QuotaInvariant s2 := by
  let init : ConcurrentState := {
    blobs := fun _ => none
    ownerBytes := fun _ => 0
    threads := fun _ => none
    vault := fun _ => none
    maxOwnerBytes := 10
  }
  let s1 := applyStep init (.putBlob "b1" 6 "alice" [] 100)
  let s2 := commitBlindAddSplitPut s1 "b2" 6 "alice" [] 100
  refine ⟨init, s1, s2, "alice", ?_, ?_, rfl, rfl, ?_⟩
  · intro _; exact Nat.zero_le 10
  · decide
  · intro hinv
    exact absurd (hinv "alice") (by decide)

/-- CAS-guarded split-phase commit: re-checks at commit time that `ownerBytes` has not changed
    since the read phase (`observedUsed`) and remains within `maxOwnerBytes`. -/
def commitCasGuardedSplitPut (s : ConcurrentState) (id : BlobId) (size : Nat)
    (owner : KeyHash) (recipients : List KeyHash) (exp : Timestamp)
    (observedUsed : Nat) : ConcurrentState :=
  if s.ownerBytes owner = observedUsed ∧ observedUsed + size ≤ s.maxOwnerBytes then
    applyStep s (.putBlob id size owner recipients exp)
  else
    s

theorem cas_guarded_split_put_preserves_quota (s : ConcurrentState) (id : BlobId)
    (size : Nat) (owner : KeyHash) (recipients : List KeyHash) (exp : Timestamp)
    (observedUsed : Nat) (hinv : QuotaInvariant s) :
    QuotaInvariant (commitCasGuardedSplitPut s id size owner recipients exp observedUsed) := by
  unfold commitCasGuardedSplitPut
  split
  · exact applyStep_preserves_quota s (.putBlob id size owner recipients exp) hinv
  · exact hinv

end DeliverySpec.Concurrency
