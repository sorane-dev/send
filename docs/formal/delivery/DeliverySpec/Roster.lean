/-
  Distributed Document Delivery v2 — Roster Management, QR Intake (soraneSpot v2),
  mdoc Auto-Revocation & AI HITL Boundary (Lean 4)
  Matches:
    - docs/design/roster-management-ja.md
    - protocol/roster.ts
    - protocol/spot-intake.ts
    - protocol/mdoc-issuer.ts
    - mcp/roster-tools.ts
  Verifies 5 layers (15 theorems, zero sorry / zero axiom):
    1. Column-level `role_restricted` non-interference and masked CSV protection.
    2. CRDT status transition & Join-Semilattice (Removal Wins irreversibility).
    3. mdoc issuance eligibility and Token Status List auto-revocation consistency.
    4. Hybrid reference QR (`sorane-spot-ref:`) SHA-256 digest pinning.
    5. Profile E AI agent scope isolation (`roster:read_summary` vs `roster:read_general`
       vs `roster:draft` vs `roster:commit` + mandatory HITL `ApprovalAttestation`).
-/
import DeliverySpec.Basic

namespace DeliverySpec.Roster

open DeliverySpec

/-! ## Layer 1: Column-Level `role_restricted` Non-Interference & Masked Export -/

inductive FieldSensitivity where
  | general
  | restricted
  deriving DecidableEq, Repr

inductive ExportMask where
  | none
  | partialMask
  | omit
  deriving DecidableEq, Repr

structure RosterFieldSpec where
  fieldId : String
  sensitivity : FieldSensitivity
  allowedRoles : List String
  exportMask : ExportMask
  deriving DecidableEq, Repr

structure RoleKey where
  kid : String
  role : String
  retiring : Bool
  deriving DecidableEq, Repr

def selectFieldWrapKeys (field : RosterFieldSpec) (keys : List RoleKey) : List RoleKey :=
  keys.filter (fun k =>
    !k.retiring &&
    match field.sensitivity with
    | .general => true
    | .restricted => field.allowedRoles.contains k.role)

theorem restricted_field_excludes_unauthorized_roles
    (field : RosterFieldSpec) (keys : List RoleKey) (k : RoleKey)
    (hres : field.sensitivity = .restricted)
    (hmem : k ∈ selectFieldWrapKeys field keys) :
    k.retiring = false ∧ field.allowedRoles.contains k.role = true := by
  unfold selectFieldWrapKeys at hmem
  rw [List.mem_filter] at hmem
  rcases hmem with ⟨_, hcond⟩
  rw [hres] at hcond
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hcond
  exact hcond

theorem restricted_field_empty_roles_fail_closed
    (field : RosterFieldSpec) (keys : List RoleKey)
    (hres : field.sensitivity = .restricted)
    (hempty : field.allowedRoles = []) :
    selectFieldWrapKeys field keys = [] := by
  unfold selectFieldWrapKeys
  rw [hres, hempty]
  simp

def isColumnVisibleInCsv (field : RosterFieldSpec) (applyMask : Bool) (hasDecryptedMap : Bool) : Bool :=
  if field.sensitivity == .restricted && !hasDecryptedMap then
    false
  else if applyMask && field.exportMask == .omit then
    false
  else
    true

theorem masked_csv_excludes_restricted_without_decrypt
    (field : RosterFieldSpec) (applyMask : Bool)
    (hres : field.sensitivity = .restricted) :
    isColumnVisibleInCsv field applyMask false = false := by
  unfold isColumnVisibleInCsv
  simp [hres]

/-! ## Layer 2: CRDT Roster Entry Status & Removal-Wins Join-Semilattice -/

inductive RosterStatus where
  | pending
  | active
  | temporarilyAway
  | checkedOut
  | removed
  deriving DecidableEq, Repr

/-- Applying a status transition respects terminal `removed` irreversibility (Removal Wins). -/
def applyStatusEvent (cur next : RosterStatus) : RosterStatus :=
  match cur with
  | .removed => .removed
  | _ => next

theorem removed_entry_never_revives (next : RosterStatus) :
    applyStatusEvent .removed next = .removed := by
  rfl

/-- Monotonic rank for terminal/lifecycle join (Removal Wins over all states). -/
def rosterLifecycleRank : RosterStatus → Nat
  | .pending => 0
  | .active => 1
  | .temporarilyAway => 2
  | .checkedOut => 3
  | .removed => 4

def rosterLifecycleJoin (a b : RosterStatus) : RosterStatus :=
  if rosterLifecycleRank b > rosterLifecycleRank a then b else a

theorem rosterLifecycleJoin_idempotent (a : RosterStatus) :
    rosterLifecycleJoin a a = a := by
  cases a <;> simp [rosterLifecycleJoin, rosterLifecycleRank]

theorem rosterLifecycleJoin_comm (a b : RosterStatus) :
    rosterLifecycleJoin a b = rosterLifecycleJoin b a := by
  cases a <;> cases b <;> simp [rosterLifecycleJoin, rosterLifecycleRank]

theorem rosterLifecycleJoin_assoc (a b c : RosterStatus) :
    rosterLifecycleJoin (rosterLifecycleJoin a b) c =
    rosterLifecycleJoin a (rosterLifecycleJoin b c) := by
  cases a <;> cases b <;> cases c <;> simp [rosterLifecycleJoin, rosterLifecycleRank]

theorem rosterLifecycleJoin_removal_wins_left (b : RosterStatus) :
    rosterLifecycleJoin .removed b = .removed := by
  cases b <;> simp [rosterLifecycleJoin, rosterLifecycleRank]

theorem rosterLifecycleJoin_removal_wins_right (a : RosterStatus) :
    rosterLifecycleJoin a .removed = .removed := by
  cases a <;> simp [rosterLifecycleJoin, rosterLifecycleRank]

/-! ## Layer 3: mdoc Issuance Eligibility & Token Status List Auto-Revocation -/

inductive CredStatus where
  | active
  | revoked
  deriving DecidableEq, Repr

def canIssueCredential (entryStatus : RosterStatus) (autoRevokeStatuses : List RosterStatus) : Bool :=
  entryStatus != .removed && !(autoRevokeStatuses.contains entryStatus)

def isCredentialRevokedInStatusList
    (entryStatus : RosterStatus) (credStatus : CredStatus)
    (autoRevokeStatuses : List RosterStatus) : Bool :=
  credStatus == .revoked || autoRevokeStatuses.contains entryStatus

theorem removed_entry_cannot_issue_credential (autoRevoke : List RosterStatus) :
    canIssueCredential .removed autoRevoke = false := by
  unfold canIssueCredential
  simp

theorem auto_revoke_status_blocks_issuance
    (s : RosterStatus) (autoRevoke : List RosterStatus)
    (hauto : autoRevoke.contains s = true) :
    canIssueCredential s autoRevoke = false := by
  unfold canIssueCredential
  rw [hauto]
  simp

theorem auto_revoke_status_marks_status_list_revoked
    (s : RosterStatus) (c : CredStatus) (autoRevoke : List RosterStatus)
    (hauto : autoRevoke.contains s = true) :
    isCredentialRevokedInStatusList s c autoRevoke = true := by
  unfold isCredentialRevokedInStatusList
  rw [hauto]
  simp

/-! ## Layer 4: Hybrid Reference QR (`sorane-spot-ref:`) Digest Pinning -/

structure SpotRefToken where
  receiverDid : Did
  formSha256 : String
  deriving DecidableEq, Repr

def verifySpotRefLoad
    (ref : SpotRefToken) (trustedReceiver : Did)
    (fetchedDigest : String) (refSigValid formSigValid : Bool) : Bool :=
  refSigValid && formSigValid &&
  (ref.receiverDid == trustedReceiver) &&
  (fetchedDigest == ref.formSha256)

theorem hybrid_ref_qr_rejects_digest_mismatch
    (ref : SpotRefToken) (trustedReceiver : Did)
    (fetchedDigest : String) (refSigValid formSigValid : Bool)
    (hne : fetchedDigest ≠ ref.formSha256) :
    verifySpotRefLoad ref trustedReceiver fetchedDigest refSigValid formSigValid = false := by
  unfold verifySpotRefLoad
  have hbeq : (fetchedDigest == ref.formSha256) = false := beq_false_of_ne hne
  simp [hbeq]

/-! ## Layer 5: AI Agent Profile E Scope Isolation & Mandatory HITL Commit Gate -/

inductive RosterScope where
  | readSummary
  | readGeneral
  | draft
  | commit
  deriving DecidableEq, Repr

def canReadGeneralEntries (scopes : List RosterScope) : Bool :=
  scopes.contains .readGeneral

def canExecuteRosterCommit (scopes : List RosterScope) (hitlApprovalValid : Bool) : Bool :=
  scopes.contains .commit && hitlApprovalValid

theorem roster_commit_requires_hitl_approval (scopes : List RosterScope) :
    canExecuteRosterCommit scopes false = false := by
  unfold canExecuteRosterCommit
  simp

theorem roster_commit_requires_commit_scope
    (scopes : List RosterScope) (hitlApprovalValid : Bool)
    (hno : scopes.contains .commit = false) :
    canExecuteRosterCommit scopes hitlApprovalValid = false := by
  unfold canExecuteRosterCommit
  rw [hno]
  rfl

theorem summary_only_agent_cannot_read_general_or_commit (hitlApprovalValid : Bool) :
    canReadGeneralEntries [.readSummary] = false ∧
    canExecuteRosterCommit [.readSummary] hitlApprovalValid = false := by
  constructor
  · decide
  · unfold canExecuteRosterCommit
    simp

end DeliverySpec.Roster
