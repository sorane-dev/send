/-
  Distributed Document Delivery — URL-Scoped Procedure Portal, Department DID Delegation,
  dCBOR/CDDL Digest Pinning, Minimal Wallet Disclosure, and On-Device AI Draft Gate (Lean 4)
  Matches:
    - protocol/procedure-portal.ts
    - protocol/concierge-ai.ts
    - protocol/application-payload.ts
    - docs/design/procedure-concierge-ux-ja.md
    - docs/design/application-payload-cddl-ja.md

  Verifies:
    1. Closed-Scope Grounding (FAQ answers and procedure recommendations stay strictly inside the verified portal)
    2. Organizer & Delegated Department DID Binding (undelegated -> organizer_did; delegated -> authorized, non-expired department_did scoped to allowed_procedure_ids)
    3. Digest Pinning for Portal / External FAQ Pack / dCBOR CDDL Schema (tampering rejected fail-closed)
    4. Monotonic Portal Pointer `seq` Rollback Resistance (`#site=` resolution)
    5. On-Demand Minimal Wallet Disclosure & Plaintext My Number Prohibition
    6. On-Device AI Draft Confirmation Gate (no restricted/My Number extraction, no auto-commit without explicit approval)
-/

import DeliverySpec.Basic

namespace DeliverySpec.ProcedurePortal

/-- Department delegation declared inside a signed `ProcedurePortalV1`. -/
structure DepartmentDelegation where
  departmentId : String
  departmentDid : Did
  allowedProcedureIds : List String
  expiresAt : Timestamp
  deriving DecidableEq, Repr

/-- Procedure entry in a verified `ProcedurePortalV1`. -/
structure PortalProcedure where
  procedureId : String
  departmentId : Option String
  formSignerDid : Did
  deriving DecidableEq, Repr

/-- FAQ entry in a verified `ProcedurePortalV1`. -/
structure PortalFaq where
  faqId : String
  deriving DecidableEq, Repr

/-- Signed URL-scoped portal definition. -/
structure VerifiedPortal where
  portalId : String
  organizerDid : Did
  faqs : List PortalFaq
  procedures : List PortalProcedure
  delegations : List DepartmentDelegation
  expiresAt : Timestamp
  deriving DecidableEq, Repr

-- ============================================================================
-- 1. Closed-Scope Grounding
-- ============================================================================

/-- Closed-world FAQ retrieval filters strictly over the verified portal's own FAQ corpus. -/
def searchClosedScopeFaqs (portal : VerifiedPortal) (matchesQuery : PortalFaq → Bool) :
    List PortalFaq :=
  portal.faqs.filter matchesQuery

/-- Theorem 1: Every FAQ returned by closed-world search belongs to the verified portal. -/
theorem closed_scope_faq_membership (portal : VerifiedPortal)
    (matchesQuery : PortalFaq → Bool) (f : PortalFaq)
    (hmem : f ∈ searchClosedScopeFaqs portal matchesQuery) :
    f ∈ portal.faqs := by
  unfold searchClosedScopeFaqs at hmem
  exact (List.mem_filter.mp hmem).1

/-- Closed-world procedure recommendation filters strictly over the verified portal's procedures. -/
def recommendClosedScopeProcedures (portal : VerifiedPortal)
    (isEligible : PortalProcedure → Bool) : List PortalProcedure :=
  portal.procedures.filter isEligible

/-- Theorem 2: Every recommended procedure belongs to the verified portal (never fabricated). -/
theorem closed_scope_recommendation_membership (portal : VerifiedPortal)
    (isEligible : PortalProcedure → Bool) (p : PortalProcedure)
    (hmem : p ∈ recommendClosedScopeProcedures portal isEligible) :
    p ∈ portal.procedures := by
  unfold recommendClosedScopeProcedures at hmem
  exact (List.mem_filter.mp hmem).1

-- ============================================================================
-- 2. Organizer & Delegated Department DID Binding
-- ============================================================================

/-- Look up a department delegation by ID. -/
def findDelegation (delegations : List DepartmentDelegation) (depId : String) :
    Option DepartmentDelegation :=
  delegations.find? (fun d => d.departmentId == depId)

/-- Authorizes resolving a portal procedure's `form_ref` signed by `actualFormSignerDid` at time `now`. -/
def canResolveProcedureForm (portal : VerifiedPortal) (proc : PortalProcedure)
    (actualFormSignerDid : Did) (now : Timestamp) : Bool :=
  if now > portal.expiresAt then
    false
  else
    match proc.departmentId with
    | none => actualFormSignerDid == portal.organizerDid
    | some depId =>
      match findDelegation portal.delegations depId with
      | none => false
      | some dep =>
        (now ≤ dep.expiresAt) &&
        (dep.allowedProcedureIds.contains proc.procedureId) &&
        (actualFormSignerDid == dep.departmentDid)

/-- Theorem 3: Undelegated procedures require the form signer DID to match `portal.organizerDid`. -/
theorem undelegated_form_requires_organizer_did (portal : VerifiedPortal)
    (proc : PortalProcedure) (signerDid : Did) (now : Timestamp)
    (hnone : proc.departmentId = none)
    (hok : canResolveProcedureForm portal proc signerDid now = true) :
    signerDid = portal.organizerDid ∧ now ≤ portal.expiresAt := by
  unfold canResolveProcedureForm at hok
  split at hok
  · contradiction
  · rename_i hnotgt
    rw [hnone] at hok
    simp only [beq_iff_eq] at hok
    exact ⟨hok, by omega⟩

/-- Theorem 4: Delegated procedures strictly require a declared, non-expired department delegation
    that explicitly authorizes `proc.procedureId` and matches `dep.departmentDid`. -/
theorem delegated_form_requires_authorized_department_and_scope (portal : VerifiedPortal)
    (proc : PortalProcedure) (depId : String) (signerDid : Did) (now : Timestamp)
    (hsome : proc.departmentId = some depId)
    (hok : canResolveProcedureForm portal proc signerDid now = true) :
    ∃ dep,
      findDelegation portal.delegations depId = some dep ∧
      now ≤ dep.expiresAt ∧
      dep.allowedProcedureIds.contains proc.procedureId = true ∧
      signerDid = dep.departmentDid := by
  unfold canResolveProcedureForm at hok
  split at hok
  · contradiction
  · rw [hsome] at hok
    cases hfind : findDelegation portal.delegations depId with
    | none =>
      rw [hfind] at hok
      contradiction
    | some dep =>
      rw [hfind] at hok
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hok
      exact ⟨dep, rfl, hok.1.1, hok.1.2, hok.2⟩

/-- Theorem 5: An expired department delegation is rejected fail-closed. -/
theorem expired_department_delegation_rejected (portal : VerifiedPortal)
    (proc : PortalProcedure) (depId : String) (dep : DepartmentDelegation)
    (signerDid : Did) (now : Timestamp)
    (hsome : proc.departmentId = some depId)
    (hfind : findDelegation portal.delegations depId = some dep)
    (hexp : dep.expiresAt < now) :
    canResolveProcedureForm portal proc signerDid now = false := by
  unfold canResolveProcedureForm
  split
  · rfl
  · rw [hsome, hfind]
    have hnotle : ¬ (now ≤ dep.expiresAt) := Nat.not_le.mpr hexp
    simp [hnotle]

/-- Theorem 6: Cross-department form substitution (a different department DID) is rejected fail-closed. -/
theorem cross_department_form_substitution_rejected (portal : VerifiedPortal)
    (proc : PortalProcedure) (depId : String) (dep : DepartmentDelegation)
    (otherDid : Did) (now : Timestamp)
    (hsome : proc.departmentId = some depId)
    (hfind : findDelegation portal.delegations depId = some dep)
    (hne : otherDid ≠ dep.departmentDid) :
    canResolveProcedureForm portal proc otherDid now = false := by
  unfold canResolveProcedureForm
  split
  · rfl
  · rw [hsome, hfind]
    have hbeq : (otherDid == dep.departmentDid) = false := beq_false_of_ne hne
    simp [hbeq]

-- ============================================================================
-- 3. Digest Pinning (Portal / FAQ Pack / dCBOR CDDL Schema)
-- ============================================================================

/-- Verifies a digest-pinned resource (portal token, external FAQ pack, or dCBOR CDDL schema). -/
def verifyPinnedDigest (expectedDigest actualDigest : String) (sigValid : Bool) : Bool :=
  sigValid && (expectedDigest == actualDigest)

/-- Theorem 7: Digest pinning rejects any payload or CDDL schema mismatch fail-closed. -/
theorem digest_pinning_rejects_mismatch (expectedDigest actualDigest : String) (sigValid : Bool)
    (hne : expectedDigest ≠ actualDigest) :
    verifyPinnedDigest expectedDigest actualDigest sigValid = false := by
  unfold verifyPinnedDigest
  have hbeq : (expectedDigest == actualDigest) = false := beq_false_of_ne hne
  simp [hbeq]

-- ============================================================================
-- 4. Monotonic Portal Pointer `seq` Rollback Guard (`#site=`)
-- ============================================================================

/-- Accepts a `.well-known/sorane-portal.json` pointer update only if signed and monotonic. -/
def acceptPortalPointerUpdate (lastSeenSeq newSeq : Nat) (sigValid : Bool)
    (organizerMatches : Bool) : Bool :=
  sigValid && organizerMatches && (lastSeenSeq ≤ newSeq)

/-- Theorem 8: Portal pointer rollback (`newSeq < lastSeenSeq`) is always rejected. -/
theorem pointer_seq_rollback_rejected (lastSeenSeq newSeq : Nat)
    (sigValid organizerMatches : Bool) (hroll : newSeq < lastSeenSeq) :
    acceptPortalPointerUpdate lastSeenSeq newSeq sigValid organizerMatches = false := by
  unfold acceptPortalPointerUpdate
  have hnotle : ¬ (lastSeenSeq ≤ newSeq) := Nat.not_le.mpr hroll
  simp [hnotle]

/-- Theorem 9: An accepted portal pointer guarantees valid signature, matching organizer, and monotonic `seq`. -/
theorem pointer_update_requires_valid_sig_and_monotonic_seq (lastSeenSeq newSeq : Nat)
    (sigValid organizerMatches : Bool)
    (hok : acceptPortalPointerUpdate lastSeenSeq newSeq sigValid organizerMatches = true) :
    sigValid = true ∧ organizerMatches = true ∧ lastSeenSeq ≤ newSeq := by
  unfold acceptPortalPointerUpdate at hok
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
  exact ⟨hok.1.1, hok.1.2, hok.2⟩

-- ============================================================================
-- 5. On-Demand Minimal Wallet Disclosure & Plaintext My Number Guard
-- ============================================================================

/-- Discloses strictly the claims in `requiredClaims` or explicitly chosen `selectedOptionalClaims`. -/
def filterMinimalDisclosedClaims (allClaims requiredClaims selectedOptionalClaims : List String) :
    List String :=
  allClaims.filter (fun c => requiredClaims.contains c || selectedOptionalClaims.contains c)

/-- Theorem 10: Minimal Wallet disclosure never releases any claim outside required ∪ user-selected optional. -/
theorem minimal_disclosure_subset_of_authorized_claims
    (allClaims requiredClaims selectedOptionalClaims : List String) (c : String)
    (hmem : c ∈ filterMinimalDisclosedClaims allClaims requiredClaims selectedOptionalClaims) :
    requiredClaims.contains c = true ∨ selectedOptionalClaims.contains c = true := by
  unfold filterMinimalDisclosedClaims at hmem
  have hpred := (List.mem_filter.mp hmem).2
  simp only [Bool.or_eq_true] at hpred
  exact hpred

/-- Checks whether an application field name is a My Number identifier. -/
def isMyNumberField (fieldId : String) : Bool :=
  (fieldId == "individual_number") || (fieldId == "my_number") || (fieldId == "personal_number")

/-- Application payload validation rejects any plaintext My Number field. -/
def validatePlaintextApplicationFields (fieldIds : List String) : Bool :=
  !(fieldIds.any isMyNumberField)

/-- Theorem 11: Validated plaintext application fields never contain `individual_number`. -/
theorem plaintext_my_number_forbidden_in_application_fields (fieldIds : List String)
    (hok : validatePlaintextApplicationFields fieldIds = true) :
    "individual_number" ∉ fieldIds := by
  intro hmem
  unfold validatePlaintextApplicationFields at hok
  have hany : fieldIds.any isMyNumberField = true := by
    refine List.any_eq_true.mpr ⟨"individual_number", hmem, ?_⟩
    decide
  rw [hany] at hok
  contradiction

-- ============================================================================
-- 6. On-Device AI Draft Confirmation Gate (No Auto-Commit / No Restricted Extraction)
-- ============================================================================

/-- Descriptor of a form field eligible for on-device AI draft extraction. -/
structure DraftFieldMeta where
  fieldId : String
  isRestricted : Bool
  deriving DecidableEq, Repr

/-- Sanitizer gate matching `protocol/concierge-ai.ts`: excludes restricted and My Number fields. -/
def allowAiDraftField (f : DraftFieldMeta) : Bool :=
  (!f.isRestricted) && (!isMyNumberField f.fieldId)

/-- Theorem 12: On-device AI draft extraction never targets restricted or My Number fields. -/
theorem ai_draft_excludes_restricted_and_my_number (f : DraftFieldMeta)
    (hok : allowAiDraftField f = true) :
    f.isRestricted = false ∧ isMyNumberField f.fieldId = false := by
  unfold allowAiDraftField at hok
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hok
  exact hok

/-- Commits an AI-extracted draft value into form state ONLY when explicitly approved by the user. -/
def applyAiDraftCandidate (currentValue draftValue : Option String) (userApproved : Bool) :
    Option String :=
  if userApproved then draftValue else currentValue

/-- Theorem 13: Without explicit user approval, AI draft candidates never mutate form state. -/
theorem ai_draft_never_commits_without_user_approval (currentValue draftValue : Option String) :
    applyAiDraftCandidate currentValue draftValue false = currentValue := by
  rfl

end DeliverySpec.ProcedurePortal
