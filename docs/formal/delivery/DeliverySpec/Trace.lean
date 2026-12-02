/-
  Distributed Document Delivery v2 — TOFU Vault State Machine & End-to-End Trace Refinement
  Verifies:
    1. TOFU Vault immutability: pinned DID cannot be silently swapped unless allowDidChange = true.
    2. TOFU Vault anti-rollback & anti-equivocation: seq cannot decrease, and same-seq proof cannot differ.
    3. End-to-End Delivery Trace (seal -> fanout -> partial outage -> collect -> open -> ack):
       - Survivable delivery when >= 1 relay remains up.
       - Confidentiality / recipient isolation against misdelivery.
       - Ack removes acknowledged envelope from all reachable relays.
-/
import DeliverySpec.Basic
import DeliverySpec.Crypto
import DeliverySpec.Bcp

namespace DeliverySpec.Trace

open DeliverySpec.Crypto
open DeliverySpec.Bcp

structure PinnedEntry where
  did : Did
  seq : Nat
  proof : String
  deriving DecidableEq, Repr

inductive TofuResult where
  | pinned (entry : PinnedEntry)
  | rejectedDidMismatch
  | rejectedSeqRollback
  | rejectedEquivocation
  deriving DecidableEq, Repr

/-- TOFU Vault update rule matching protocol/alias-vault.ts (`resolveAliasWithVaultCache`). -/
def pinVault (existing : Option PinnedEntry) (incoming : PinnedEntry) (allowDidChange : Bool) :
    TofuResult :=
  match existing with
  | none => .pinned incoming
  | some prev =>
    if prev.did ≠ incoming.did && !allowDidChange then
      .rejectedDidMismatch
    else if prev.did == incoming.did && incoming.seq < prev.seq then
      .rejectedSeqRollback
    else if prev.did == incoming.did && incoming.seq == prev.seq && incoming.proof ≠ prev.proof then
      .rejectedEquivocation
    else
      .pinned incoming

theorem tofu_did_immutable (prev incoming : PinnedEntry) (hne : prev.did ≠ incoming.did) :
    pinVault (some prev) incoming false = .rejectedDidMismatch := by
  unfold pinVault
  simp [hne]

theorem tofu_seq_no_rollback (prev incoming : PinnedEntry) (allow : Bool)
    (hsame : prev.did = incoming.did) (hlt : incoming.seq < prev.seq) :
    pinVault (some prev) incoming allow = .rejectedSeqRollback := by
  unfold pinVault
  simp [hsame, hlt]

theorem tofu_no_equivocation (prev incoming : PinnedEntry) (allow : Bool)
    (hsame : prev.did = incoming.did) (heqseq : incoming.seq = prev.seq)
    (hdiff : incoming.proof ≠ prev.proof) :
    pinVault (some prev) incoming allow = .rejectedEquivocation := by
  unfold pinVault
  simp [hsame, heqseq, hdiff]

/-- End-to-End Trace Model: fanout writes envelopeId to every currently-up relay. -/
def fanoutDeliver (relays : List RelayNode) (eid : EnvelopeId) : List RelayNode :=
  relays.map (fun r => if r.isUp then { r with envelopes := eid :: r.envelopes } else r)

/-- Simulate partial outage after fanout: some relays may go down, at least one stays up. -/
def applyOutage (relays : List RelayNode) (stayUp : String → Bool) : List RelayNode :=
  relays.map (fun r => { r with isUp := r.isUp && stayUp r.url })

/-- Acknowledge (delete) envelopeId on all currently-up relays. -/
def ackOnUpRelays (relays : List RelayNode) (eid : EnvelopeId) : List RelayNode :=
  relays.map (fun r => if r.isUp then { r with envelopes := r.envelopes.filter (fun x => x != eid) } else r)

theorem e2e_survivable_delivery (relays : List RelayNode) (stayUp : String → Bool)
    (env : SealedEnvelopeModel) (senderDid recipientDid : Did) (docId ct : String)
    (hvalid : env.ciphertextValid = true)
    (haad : env.aad = { protocol := "sorane.delivery.v2", senderDid := senderDid, recipientDid := recipientDid, docId := docId, contentType := ct })
    (hsurvive : ∃ r ∈ relays, r.isUp = true ∧ stayUp r.url = true) :
    env.envelopeId ∈ dedupEnvelopes (collectInboxRaw (applyOutage (fanoutDeliver relays env.envelopeId) stayUp)) ∧
    (openEnvelope env recipientDid docId).isSome = true := by
  rcases hsurvive with ⟨r, hr_mem, hr_up, hr_stay⟩
  constructor
  · rw [collectInbox_complete_under_outage]
    refine ⟨{ url := r.url, provider := r.provider, isUp := true, envelopes := env.envelopeId :: r.envelopes }, ?_, rfl, ?_⟩
    · unfold applyOutage fanoutDeliver
      rw [List.mem_map]
      refine ⟨{ r with envelopes := env.envelopeId :: r.envelopes }, ?_, ?_⟩
      · rw [List.mem_map]
        exact ⟨r, hr_mem, by simp [hr_up]⟩
      · simp [hr_up, hr_stay]
    · simp
  · unfold openEnvelope
    simp [hvalid, haad]

theorem e2e_confidentiality_recipient_isolation (env : SealedEnvelopeModel)
    (senderDid recipientDid attackerDid : Did) (docId ct : String)
    (hvalid : env.ciphertextValid = true)
    (haad : env.aad = { protocol := "sorane.delivery.v2", senderDid := senderDid, recipientDid := recipientDid, docId := docId, contentType := ct })
    (hne : recipientDid ≠ attackerDid) :
    openEnvelope env attackerDid docId = none := by
  have hrec : (openEnvelope env recipientDid docId).isSome := by
    unfold openEnvelope
    simp [hvalid, haad]
  exact openEnvelope_recipient_binding env recipientDid attackerDid docId hne hrec

theorem e2e_ack_removes_from_up_relays (relays : List RelayNode) (eid : EnvelopeId) :
    eid ∉ dedupEnvelopes (collectInboxRaw (ackOnUpRelays relays eid)) := by
  intro hmem
  rw [collectInbox_complete_under_outage] at hmem
  rcases hmem with ⟨r', hr'_mem, hr'_up, heid⟩
  unfold ackOnUpRelays at hr'_mem
  rw [List.mem_map] at hr'_mem
  rcases hr'_mem with ⟨r, _, hr_eq⟩
  split at hr_eq
  · next hup =>
    subst hr_eq
    simp at heid
  · next hdown =>
    subst hr_eq
    simp [hdown] at hr'_up

/-- Tombstone-filtered collection (ProcessedEnvelopeStore): once an envelope is recorded
    in `tombstone`, it is never returned again even after arbitrary relay outages/recoveries. -/
def collectWithTombstone (relays : List RelayNode) (tombstone : List EnvelopeId) : List EnvelopeId :=
  (dedupEnvelopes (collectInboxRaw relays)).filter (fun eid => !(eid ∈ tombstone))

theorem zombie_tombstone_at_most_once (relays : List RelayNode) (tombstone : List EnvelopeId)
    (eid : EnvelopeId) (hprocessed : eid ∈ tombstone) :
    eid ∉ collectWithTombstone relays tombstone := by
  unfold collectWithTombstone
  intro hmem
  rw [List.mem_filter] at hmem
  simp [hprocessed] at hmem

/-- Ad-hoc Dead Drop createOnly write: never overwrites an existing envelope entry. -/
def upsertDrop (store : EnvelopeId → Option String) (eid : EnvelopeId) (payload : String)
    (createOnly : Bool) : EnvelopeId → Option String :=
  match store eid with
  | some _ =>
    if createOnly then store
    else fun x => if x == eid then some payload else store x
  | none =>
    fun x => if x == eid then some payload else store x

theorem drop_createOnly_preserves_existing (store : EnvelopeId → Option String)
    (eid : EnvelopeId) (existingPayload newPayload : String)
    (hex : store eid = some existingPayload) :
    upsertDrop store eid newPayload true eid = some existingPayload := by
  unfold upsertDrop
  simp [hex]

/-- Operational subkey revocation preserves subject_did and recipient_bucket (keyHash). -/
structure ManifestWithSubkeys where
  subjectDid : Did
  recipientBucket : KeyHash
  seq : Nat
  signingSubkeys : List String
  deriving DecidableEq, Repr

def revokeSigningSubkey (m : ManifestWithSubkeys) (kid : String) : ManifestWithSubkeys :=
  { m with
    seq := m.seq + 1
    signingSubkeys := m.signingSubkeys.filter (fun k => k != kid) }

theorem subkey_revocation_preserves_bucket (m : ManifestWithSubkeys) (kid : String) :
    (revokeSigningSubkey m kid).subjectDid = m.subjectDid ∧
    (revokeSigningSubkey m kid).recipientBucket = m.recipientBucket ∧
    kid ∉ (revokeSigningSubkey m kid).signingSubkeys := by
  unfold revokeSigningSubkey
  refine ⟨rfl, rfl, ?_⟩
  simp

end DeliverySpec.Trace
