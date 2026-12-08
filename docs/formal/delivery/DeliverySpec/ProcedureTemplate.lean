/-
  Distributed Document Delivery — Declarative Procedure Template & Intake Review Model (Lean 4)
  Matches:
    - protocol/procedure-template.ts
    - docs/procedure-template-ja.md
    - docs/templates/risai-shomei.procedure.md

  Verifies:
    1. Restricted field role-isolation preservation through template compilation
    2. OID4VP identity-verification requirement preservation (no silent downgrade)
    3. Self-reported web/Spot submissions always enter pendingReview state
    4. Credential issuance strictly requires staff approval (never from self-reported state)
-/

import DeliverySpec.Basic

namespace DeliverySpec.ProcedureTemplate

/-- Field declaration in a declarative `.procedure.md` template. -/
structure TemplateField where
  fieldId : String
  restrictedRoles : List String
  required : Bool
  deriving DecidableEq, Repr

/-- Top-level declarative procedure template. -/
structure ProcedureTemplate where
  procedureId : String
  requireOid4vp : Bool
  issuesCredential : Bool
  fields : List TemplateField
  deriving DecidableEq, Repr

/-- Compiled roster column schema generated from a ProcedureTemplate. -/
structure CompiledRosterColumn where
  fieldId : String
  restrictedRoles : List String
  required : Bool
  deriving DecidableEq, Repr

/-- Compiled soraneSpot intake form + roster target. -/
structure CompiledProcedure where
  procedureId : String
  requireOid4vp : Bool
  issuesCredential : Bool
  columns : List CompiledRosterColumn
  deriving DecidableEq, Repr

def compileField (f : TemplateField) : CompiledRosterColumn :=
  { fieldId := f.fieldId
    restrictedRoles := f.restrictedRoles
    required := f.required }

def compileProcedure (t : ProcedureTemplate) : CompiledProcedure :=
  { procedureId := t.procedureId
    requireOid4vp := t.requireOid4vp
    issuesCredential := t.issuesCredential
    columns := t.fields.map compileField }

/-- Theorem 1: Every restricted field in the template retains its exact role restriction after compilation. -/
theorem compile_preserves_restricted_roles (t : ProcedureTemplate) (f : TemplateField)
    (hmem : f ∈ t.fields) :
    ∃ c ∈ (compileProcedure t).columns,
      c.fieldId = f.fieldId ∧ c.restrictedRoles = f.restrictedRoles := by
  refine ⟨compileField f, ?_, rfl, rfl⟩
  simp only [compileProcedure]
  exact List.mem_map_of_mem hmem

/-- Theorem 2: OID4VP verification requirement is never silently relaxed during compilation. -/
theorem compile_preserves_oid4vp_requirement (t : ProcedureTemplate)
    (hreq : t.requireOid4vp = true) :
    (compileProcedure t).requireOid4vp = true := by
  simp [compileProcedure, hreq]

/-- Review status of a procedure intake entry. -/
inductive IntakeReviewStatus where
  | pendingReview
  | clarificationRequested
  | approved
  | rejected
  deriving DecidableEq, Repr

/-- Submitted procedure intake entry. -/
structure ProcedureEntry where
  entryId : String
  selfReported : Bool
  reviewStatus : IntakeReviewStatus
  deriving DecidableEq, Repr

/-- Accept a web / soraneSpot submission into the ledger. -/
def ingestSpotSubmission (entryId : String) : ProcedureEntry :=
  { entryId := entryId
    selfReported := true
    reviewStatus := .pendingReview }

/-- Theorem 3: Any web/Spot submission enters pendingReview as self-reported (never pre-approved). -/
theorem spot_submission_always_pending_review (entryId : String) :
    (ingestSpotSubmission entryId).selfReported = true ∧
    (ingestSpotSubmission entryId).reviewStatus = .pendingReview ∧
    (ingestSpotSubmission entryId).reviewStatus ≠ .approved := by
  refine ⟨rfl, rfl, ?_⟩
  simp [ingestSpotSubmission]

/-- Staff review transition authorized by a verified reviewer role. -/
def applyStaffReview (entry : ProcedureEntry) (staffAuthorized : Bool)
    (decision : IntakeReviewStatus) : ProcedureEntry :=
  if staffAuthorized then
    { entry with reviewStatus := decision }
  else
    entry

/-- Theorem 4: Unauthorized callers cannot promote a pending entry to approved. -/
theorem unauthorized_review_cannot_approve (entry : ProcedureEntry)
    (hpend : entry.reviewStatus = .pendingReview) :
    (applyStaffReview entry false .approved).reviewStatus = .pendingReview := by
  simp [applyStaffReview, hpend]

/-- Gate for issuing a procedure credential (e.g., disaster victim certificate VC). -/
def canIssueProcedureCredential (proc : CompiledProcedure) (entry : ProcedureEntry) : Bool :=
  proc.issuesCredential && (entry.reviewStatus == .approved)

/-- Theorem 5: Credential issuance strictly requires staff approval and template authorization. -/
theorem credential_issuance_requires_staff_approval (proc : CompiledProcedure)
    (entry : ProcedureEntry)
    (hok : canIssueProcedureCredential proc entry = true) :
    proc.issuesCredential = true ∧ entry.reviewStatus = .approved := by
  unfold canIssueProcedureCredential at hok
  simp only [Bool.and_eq_true, beq_iff_eq] at hok
  exact hok

/-- Theorem 6: A freshly ingested self-reported Spot submission can never directly trigger credential issuance. -/
theorem self_reported_spot_cannot_issue_credential (proc : CompiledProcedure) (entryId : String) :
    canIssueProcedureCredential proc (ingestSpotSubmission entryId) = false := by
  simp [canIssueProcedureCredential, ingestSpotSubmission]

end DeliverySpec.ProcedureTemplate
