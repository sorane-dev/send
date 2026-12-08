/-
  Distributed Document Delivery v2 — Profile E: AI Agent Delegation & Audit (Lean 4)
  Matches:
    - docs/design/agent-delegation-and-mcp.md
    - docs/schemas/delivery-protocol-v2.schema.json
  Verifies:
    1. Scoped Delegation & No Privilege Escalation (Manifest ∩ Delegation VC).
    2. Re-delegation Chain Attenuation (monotonic scope/TTL/depth reduction).
    3. Immediate Revocation via EndpointManifest.seq update.
    4. Actor Non-Impersonation (AI agent subkey can never authenticate as principal root).
    5. Human-in-the-Loop (HITL) Countersignature Enforcement.
    6. Root-Only Relay Operations Reject Delegated Sessions.
    7. Tamper-Evident Audit Log Hash Chain.
-/
import DeliverySpec.Basic

namespace DeliverySpec.Delegation

/-- Actor category for signing keys and envelope verification. -/
inductive ActorType where
  | principal
  | aiAgent
  | serviceBot
  deriving DecidableEq, Repr

/-- Scoped relay & client actions delegable to an AI agent. -/
inductive DelegationScope where
  | inboxRead
  | inboxAck
  | blobDownload
  | blobUpload
  | envelopeDraft
  | envelopeSend
  | threadRead
  | threadPostSubmission
  | threadPostValidationReport
  | threadPostClarificationRequest
  | threadPostHandoff
  | threadPostAcceptance
  | notificationRead
  | oid4vpRequest
  | oid4vpVerify
  | channelEstablish
  deriving DecidableEq, Repr

/-- Root-only administrative relay operations that can NEVER be delegated. -/
inductive RootOnlyOp where
  | putManifest
  | succeedRootKey
  | bindAlias
  | deleteAlias
  | mutateNotificationSub
  | manageStorageBuckets
  deriving DecidableEq, Repr

/-- Relay session authentication kind. -/
inductive SessionAuth where
  | rootKey (principalDid : Did)
  | delegatedAgent (principalDid : Did) (actorDid : Did) (signingKeyId : String)
      (effectiveScopes : List DelegationScope)
  deriving DecidableEq, Repr

/-- Manifest signing subkey entry with optional delegation metadata. -/
structure ManifestAgentSubkey where
  id : String
  actorType : ActorType
  actorDid : Did
  scopes : List DelegationScope
  expiresAt : Timestamp
  deriving DecidableEq, Repr

/-- Model of AgentDelegationCredential (W3C VC v2 + CoseSign1Proof2024). -/
structure DelegationVc where
  issuer : Did
  principalDid : Did
  actorDid : Did
  signingKeyId : String
  actorType : ActorType
  scopes : List DelegationScope
  validFrom : Timestamp
  validUntil : Timestamp
  maxDepth : Nat
  sigValid : Bool
  requireHumanFor : List DelegationScope
  deriving DecidableEq, Repr

/-- Effective scopes = Manifest.scopes ∩ DelegationVC.scopes. -/
def effectiveScopes (manifestScopes vcScopes : List DelegationScope) : List DelegationScope :=
  vcScopes.filter (fun s => manifestScopes.contains s)

/-- Exact intersection semantics of `effectiveScopes`. -/
theorem effectiveScopes_mem_iff (manifestScopes vcScopes : List DelegationScope)
    (s : DelegationScope) :
    (effectiveScopes manifestScopes vcScopes).contains s = true ↔
      manifestScopes.contains s = true ∧ vcScopes.contains s = true := by
  unfold effectiveScopes
  constructor
  · intro h
    have hmem := List.mem_filter.mp (List.contains_iff_mem.mp h)
    exact ⟨hmem.2, List.contains_iff_mem.mpr hmem.1⟩
  · rintro ⟨hm, hv⟩
    exact List.contains_iff_mem.mpr (List.mem_filter.mpr ⟨List.contains_iff_mem.mp hv, hm⟩)

def verifyDelegationSession (subkeys : List ManifestAgentSubkey) (vc : DelegationVc)
    (now : Timestamp) : Option SessionAuth :=
  if !vc.sigValid || vc.issuer != vc.principalDid || now < vc.validFrom || vc.validUntil ≤ now then
    none
  else
    match subkeys.find? (fun sk =>
      sk.id == vc.signingKeyId &&
      sk.actorDid == vc.actorDid &&
      now < sk.expiresAt) with
    | none => none
    | some sk =>
      some (.delegatedAgent vc.principalDid vc.actorDid vc.signingKeyId (effectiveScopes sk.scopes vc.scopes))

def authorizeDelegatedScope (auth : SessionAuth) (required : DelegationScope) : Bool :=
  match auth with
  | .rootKey _ => true
  | .delegatedAgent _ _ _ scopes => scopes.contains required

/-- Theorem 1: A delegated session cannot escalate beyond Manifest ∩ Delegation VC scopes. -/
theorem delegation_no_privilege_escalation (manifestScopes vcScopes : List DelegationScope)
    (principalDid actorDid : Did) (kid : String) (req : DelegationScope)
    (hmissing : manifestScopes.contains req = false ∨ vcScopes.contains req = false) :
    authorizeDelegatedScope
      (.delegatedAgent principalDid actorDid kid (effectiveScopes manifestScopes vcScopes)) req = false := by
  simp only [authorizeDelegatedScope, effectiveScopes]
  cases hres : (vcScopes.filter (fun s => manifestScopes.contains s)).contains req with
  | false => rfl
  | true =>
    have hmem : req ∈ vcScopes.filter (fun s => manifestScopes.contains s) :=
      List.contains_iff_mem.mp hres
    rw [List.mem_filter] at hmem
    rcases hmissing with hm | hv
    · rw [hm] at hmem
      exact False.elim (Bool.false_ne_true hmem.2)
    · have hcv : vcScopes.contains req = true := List.contains_iff_mem.mpr hmem.1
      rw [hv] at hcv
      exact False.elim (Bool.false_ne_true hcv)

/-- 2. Re-delegation Attenuation Check. -/
def isAttenuatedChild (parent child : DelegationVc) : Bool :=
  child.sigValid &&
  child.issuer == parent.actorDid &&
  child.principalDid == parent.principalDid &&
  parent.maxDepth > 0 &&
  child.maxDepth < parent.maxDepth &&
  parent.validFrom ≤ child.validFrom &&
  child.validUntil ≤ parent.validUntil &&
  child.scopes.all (fun s => parent.scopes.contains s)

/-- Theorem 2: Valid re-delegation strictly reduces depth and never exceeds parent scopes or TTL. -/
theorem chain_attenuation_monotonic (parent child : DelegationVc)
    (hvalid : isAttenuatedChild parent child = true) :
    child.maxDepth < parent.maxDepth ∧
    child.validUntil ≤ parent.validUntil ∧
    (∀ s, s ∈ child.scopes → parent.scopes.contains s = true) := by
  unfold isAttenuatedChild at hvalid
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hvalid
  refine ⟨hvalid.1.1.1.2, hvalid.1.2, ?_⟩
  intro s hs
  have hall := List.all_eq_true.mp hvalid.2
  exact hall s hs

/-- Theorem 3: Removing an agent signing key via Manifest.seq update immediately revokes sessions. -/
theorem delegation_revoked_by_manifest_seq (subkeys : List ManifestAgentSubkey)
    (vc : DelegationVc) (now : Timestamp)
    (hrevoked : ∀ sk ∈ subkeys, sk.id ≠ vc.signingKeyId) :
    verifyDelegationSession subkeys vc now = none := by
  unfold verifyDelegationSession
  split
  · rfl
  · have hfind : subkeys.find? (fun sk =>
        sk.id == vc.signingKeyId && sk.actorDid == vc.actorDid && now < sk.expiresAt) = none := by
      rw [List.find?_eq_none]
      intro sk hmem
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, not_and]
      intro hpair _
      exact absurd hpair.1 (hrevoked sk hmem)
    rw [hfind]

/-- 4. Envelope Actor Verification (Principal vs Delegated AI Agent). -/
inductive VerifiedActor where
  | principal (did : Did)
  | delegatedAgent (principalDid : Did) (actorDid : Did) (humanApproved : Bool)
  | rejected
  deriving DecidableEq, Repr

structure ApprovalAttestation where
  approvedByDid : Did
  recipientDid : Did
  docSha256 : KeyHash
  delegationDigest : KeyHash
  sigValid : Bool
  deriving DecidableEq, Repr

def verifyEnvelopeActor (principalDid : Did) (kid : String) (envelopeSigValid : Bool)
    (subkey : Option ManifestAgentSubkey) (vc : Option DelegationVc)
    (recipientDid : Did) (docSha256 delegationDigest : KeyHash)
    (action : DelegationScope) (recipientRequiresCountersign : Bool)
    (approval : Option ApprovalAttestation) (now : Timestamp) : VerifiedActor :=
  if !envelopeSigValid then
    .rejected
  else if kid == s!"{principalDid}#root" then
    .principal principalDid
  else
    match subkey, vc with
    | some sk, some d =>
      if sk.id != kid || sk.actorDid != d.actorDid || !d.sigValid ||
         d.issuer != principalDid || d.principalDid != principalDid ||
         now < d.validFrom || d.validUntil ≤ now || sk.expiresAt ≤ now then
        .rejected
      else if sk.actorType == .principal then
        .principal principalDid
      else if !(effectiveScopes sk.scopes d.scopes).contains action then
        .rejected
      else
        let needsApproval := recipientRequiresCountersign || d.requireHumanFor.contains action
        let approvalOk := match approval with
          | some a =>
            a.sigValid &&
            a.approvedByDid == principalDid &&
            a.recipientDid == recipientDid &&
            a.docSha256 == docSha256 &&
            a.delegationDigest == delegationDigest
          | none => false
        if needsApproval && !approvalOk then
          .rejected
        else
          .delegatedAgent principalDid sk.actorDid approvalOk
    | _, _ => .rejected

/-- Theorem 4a: Any envelope with an invalid signature (including `#root`) is strictly rejected. -/
theorem verifyEnvelopeActor_rejects_invalid_sig (principalDid : Did) (kid : String)
    (subkey : Option ManifestAgentSubkey) (vc : Option DelegationVc)
    (recipientDid : Did) (docSha256 delegationDigest : KeyHash)
    (action : DelegationScope) (reqCs : Bool) (approval : Option ApprovalAttestation)
    (now : Timestamp) :
    verifyEnvelopeActor principalDid kid false subkey vc recipientDid docSha256 delegationDigest
      action reqCs approval now = .rejected := by
  simp [verifyEnvelopeActor]

/-- Theorem 4b: A delegated agent envelope is rejected if `action` is not in
    `effectiveScopes` (Manifest.scopes ∩ DelegationVC.scopes). -/
theorem verifyEnvelopeActor_rejects_missing_scope (principalDid : Did) (kid : String)
    (envelopeSigValid : Bool) (sk : ManifestAgentSubkey) (d : DelegationVc)
    (recipientDid : Did) (docSha256 delegationDigest : KeyHash)
    (action : DelegationScope) (reqCs : Bool) (approval : Option ApprovalAttestation)
    (now : Timestamp)
    (hnotRoot : kid ≠ s!"{principalDid}#root")
    (hagent : sk.actorType = .aiAgent)
    (hmissing : sk.scopes.contains action = false ∨ d.scopes.contains action = false) :
    verifyEnvelopeActor principalDid kid envelopeSigValid (some sk) (some d)
      recipientDid docSha256 delegationDigest action reqCs approval now = .rejected := by
  have heff : (effectiveScopes sk.scopes d.scopes).contains action = false := by
    cases h : (effectiveScopes sk.scopes d.scopes).contains action with
    | false => rfl
    | true =>
      have ⟨hm, hv⟩ := (effectiveScopes_mem_iff sk.scopes d.scopes action).mp h
      rcases hmissing with hm0 | hv0
      · rw [hm0] at hm; exact False.elim (Bool.false_ne_true hm)
      · rw [hv0] at hv; exact False.elim (Bool.false_ne_true hv)
  unfold verifyEnvelopeActor
  cases envelopeSigValid with
  | false => simp
  | true =>
    have hbeq : (kid == s!"{principalDid}#root") = false := beq_false_of_ne hnotRoot
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hbeq, hagent]
    split
    · rfl
    · split
      · contradiction
      · rw [heff]; simp

/-- Theorem 4: An envelope signed with an AI agent subkey can never verify as principal root. -/
theorem agent_cannot_impersonate_principal (principalDid : Did) (kid : String)
    (envelopeSigValid : Bool) (sk : ManifestAgentSubkey) (vc : Option DelegationVc)
    (recipientDid : Did) (docSha256 delegationDigest : KeyHash)
    (action : DelegationScope) (reqCs : Bool) (approval : Option ApprovalAttestation)
    (now : Timestamp)
    (hnotRoot : kid ≠ s!"{principalDid}#root")
    (hagent : sk.actorType = .aiAgent) :
    verifyEnvelopeActor principalDid kid envelopeSigValid (some sk) vc recipientDid docSha256 delegationDigest
      action reqCs approval now ≠ .principal principalDid := by
  unfold verifyEnvelopeActor
  cases envelopeSigValid with
  | false =>
    simp only [Bool.not_false, ↓reduceIte]
    intro h; cases h
  | true =>
    have hbeq : (kid == s!"{principalDid}#root") = false := beq_false_of_ne hnotRoot
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hbeq]
    cases vc with
    | none => intro h; cases h
    | some d =>
      simp only [hagent]
      split
      · intro h; cases h
      · split
        · contradiction
        · split
          · intro h; cases h
          · cases approval <;> (dsimp only; split <;> (intro h; cases h))

/-- Theorem 5: HITL countersignature requirement blocks agent submission when approval is missing or invalid. -/
theorem hitl_countersign_required_enforced (principalDid : Did) (kid : String)
    (envelopeSigValid : Bool) (sk : ManifestAgentSubkey) (d : DelegationVc)
    (recipientDid : Did) (docSha256 delegationDigest : KeyHash)
    (action : DelegationScope) (reqCs : Bool) (now : Timestamp)
    (hnotRoot : kid ≠ s!"{principalDid}#root")
    (hagent : sk.actorType = .aiAgent)
    (hreq : reqCs = true ∨ d.requireHumanFor.contains action = true) :
    verifyEnvelopeActor principalDid kid envelopeSigValid (some sk) (some d)
      recipientDid docSha256 delegationDigest action reqCs none now = .rejected := by
  unfold verifyEnvelopeActor
  cases envelopeSigValid with
  | false => simp
  | true =>
    have hbeq : (kid == s!"{principalDid}#root") = false := beq_false_of_ne hnotRoot
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hbeq, hagent]
    split
    · rfl
    · split
      · contradiction
      · split
        · rfl
        · rcases hreq with hr | hd
          · simp [hr]
          · simp [List.contains_iff_mem.mp hd]

/-- 6. Root-Only Administrative Operations Guard. -/
def authorizeRootOnlyOp (auth : SessionAuth) (_op : RootOnlyOp) : Bool :=
  match auth with
  | .rootKey _ => true
  | .delegatedAgent _ _ _ _ => false

/-- Theorem 6: Root-only relay operations always reject delegated agent sessions regardless of scopes. -/
theorem root_only_ops_reject_delegation (principalDid actorDid : Did) (kid : String)
    (scopes : List DelegationScope) (op : RootOnlyOp) :
    authorizeRootOnlyOp (.delegatedAgent principalDid actorDid kid scopes) op = false := by
  rfl

/-- 7. Tamper-Evident Audit Log Hash Chain (§4.5). -/
structure AuditChainNode where
  seq : Nat
  prevHash : KeyHash
  entryHash : KeyHash
  sigValid : Bool
  deriving DecidableEq, Repr

def verifyAuditChainAux (nodes : List AuditChainNode) (expectedSeq : Nat)
    (expectedPrevHash : KeyHash) : Bool :=
  match nodes with
  | [] => true
  | n :: rest =>
    if n.sigValid && n.seq == expectedSeq && n.prevHash == expectedPrevHash then
      verifyAuditChainAux rest (expectedSeq + 1) n.entryHash
    else
      false

def verifyAuditChain (nodes : List AuditChainNode) (genesisHash : KeyHash) : Bool :=
  verifyAuditChainAux nodes 1 genesisHash

/-- Theorem 7: Tampering with an entry's hash breaks verification of the subsequent chain link. -/
theorem audit_chain_tamper_evident (n1 n1Tampered n2 : AuditChainNode) (rest : List AuditChainNode)
    (genesisHash : KeyHash)
    (hlinked : n2.prevHash = n1.entryHash)
    (htampered : n1Tampered.entryHash ≠ n1.entryHash) :
    verifyAuditChain (n1Tampered :: n2 :: rest) genesisHash = false := by
  unfold verifyAuditChain verifyAuditChainAux
  split
  · unfold verifyAuditChainAux
    have hneq : n2.prevHash ≠ n1Tampered.entryHash := by
      rw [hlinked]
      exact Ne.symm htampered
    have hbeq : (n2.prevHash == n1Tampered.entryHash) = false := beq_false_of_ne hneq
    simp [hbeq]
  · rfl

/-- 8. OID4VP Verifier Session Binding, Data Minimization & My Number Statutory Guard. -/
structure Oid4vpAgentPolicy where
  allowStatutoryIndividualNumber : Bool
  deriving DecidableEq, Repr

structure Oid4vpClaimRequest where
  requestsIndividualNumber : Bool
  isSignedRequest : Bool
  statutoryBasisValid : Bool
  principalCountersigned : Bool
  deriving DecidableEq, Repr

def authorizeAgentOid4vpRequest (policy : Oid4vpAgentPolicy) (req : Oid4vpClaimRequest) : Bool :=
  if req.requestsIndividualNumber then
    policy.allowStatutoryIndividualNumber &&
    req.isSignedRequest &&
    req.statutoryBasisValid &&
    req.principalCountersigned
  else
    true

/-- Theorem 8: An AI agent requesting an Individual Number (My Number) claim is strictly
    rejected unless delegation permits it, the request is signed, a statutory basis is valid,
    and Principal HITL countersignature is present. -/
theorem oid4vp_individual_number_requires_signed_statutory_and_grant
    (policy : Oid4vpAgentPolicy) (req : Oid4vpClaimRequest)
    (hmynum : req.requestsIndividualNumber = true)
    (hok : authorizeAgentOid4vpRequest policy req = true) :
    policy.allowStatutoryIndividualNumber = true ∧
    req.isSignedRequest = true ∧
    req.statutoryBasisValid = true ∧
    req.principalCountersigned = true := by
  unfold authorizeAgentOid4vpRequest at hok
  simp only [hmynum, ↓reduceIte, Bool.and_eq_true] at hok
  exact ⟨hok.1.1.1, hok.1.1.2, hok.1.2, hok.2⟩

/-- Strict data-minimization check: every disclosed claim must be explicitly listed in allowedClaims. -/
def checkMinimalDisclosure (allowedClaims disclosedClaims : List String) : Bool :=
  disclosedClaims.all (fun c => allowedClaims.contains c)

/-- Theorem 9: Disclosing any claim outside allowedClaims fails strict Verifier verification. -/
theorem oid4vp_no_excess_claim_disclosure (allowedClaims disclosedClaims : List String)
    (excess : String)
    (hmem : excess ∈ disclosedClaims)
    (hnotAllowed : allowedClaims.contains excess = false) :
    checkMinimalDisclosure allowedClaims disclosedClaims = false := by
  unfold checkMinimalDisclosure
  cases hres : disclosedClaims.all (fun c => allowedClaims.contains c)
  · rfl
  · have htrue : allowedClaims.contains excess = true := (List.all_eq_true.mp hres) excess hmem
    rw [hnotAllowed] at htrue
    exact False.elim (Bool.false_ne_true htrue)

/-- One-time, holder-bound OID4VP Verifier session state. -/
structure Oid4vpSessionState where
  expectedHolderDid : Did
  expiresAt : Timestamp
  consumed : Bool
  deriving DecidableEq, Repr

def verifyOid4vpSessionConsume (sess : Oid4vpSessionState) (actualSenderDid : Did)
    (now : Timestamp) (cryptoValid : Bool) : Bool :=
  !sess.consumed && now ≤ sess.expiresAt && actualSenderDid == sess.expectedHolderDid && cryptoValid

/-- Theorem 10: Replay of an already-consumed session or sender DID mismatch is always rejected. -/
theorem oid4vp_session_one_time_holder_bound (sess : Oid4vpSessionState) (actualSenderDid : Did)
    (now : Timestamp) (cryptoValid : Bool)
    (hbad : sess.consumed = true ∨ actualSenderDid ≠ sess.expectedHolderDid) :
    verifyOid4vpSessionConsume sess actualSenderDid now cryptoValid = false := by
  unfold verifyOid4vpSessionConsume
  rcases hbad with hcons | hdiff
  · simp [hcons]
  · have hbeq : (actualSenderDid == sess.expectedHolderDid) = false := beq_false_of_ne hdiff
    simp [hbeq]

/-- 9. MCP HTTP (OAuth) × Profile E Delegation Double-Attenuation. -/
def authorizeMcpHttpAction (oauthScopes delegationScopes : List String)
    (requiredScope : String) : Bool :=
  oauthScopes.contains requiredScope && delegationScopes.contains requiredScope

/-- Theorem 11: MCP HTTP execution requires the scope in BOTH the OAuth token and
    the Profile E AgentDelegationCredential (no privilege escalation from either layer alone). -/
theorem mcp_http_double_attenuation (oauthScopes delegationScopes : List String)
    (requiredScope : String)
    (hmissing : oauthScopes.contains requiredScope = false ∨
                delegationScopes.contains requiredScope = false) :
    authorizeMcpHttpAction oauthScopes delegationScopes requiredScope = false := by
  unfold authorizeMcpHttpAction
  rcases hmissing with ho | hd
  · rw [ho]; rfl
  · rw [hd]; simp

/-- 10. A2A Extension (send-cose-a2a-v1) Task ID & Encrypted Receipt Binding. -/
structure A2aTaskEnvelope where
  boundTaskId : String
  envelopeId : String
  coseSigValid : Bool
  deriving DecidableEq, Repr

def verifyA2aTaskEnvelope (expectedTaskId : String) (env : A2aTaskEnvelope) : Bool :=
  env.coseSigValid && (env.boundTaskId == expectedTaskId)

/-- Theorem 12: Replaying or substituting a COSE envelope from a different A2A task is always rejected. -/
theorem a2a_rejects_cross_task_envelope_replay (expectedTaskId : String) (env : A2aTaskEnvelope)
    (hne : env.boundTaskId ≠ expectedTaskId) :
    verifyA2aTaskEnvelope expectedTaskId env = false := by
  unfold verifyA2aTaskEnvelope
  have hbeq : (env.boundTaskId == expectedTaskId) = false := beq_false_of_ne hne
  simp [hbeq]

structure A2aEncryptedReceipt where
  receiptTaskId : String
  receiptEnvelopeId : String
  receiptSigValid : Bool
  deriving DecidableEq, Repr

def verifyA2aReceipt (expectedTaskId expectedEnvelopeId : String)
    (rcpt : A2aEncryptedReceipt) : Bool :=
  rcpt.receiptSigValid &&
  (rcpt.receiptTaskId == expectedTaskId) &&
  (rcpt.receiptEnvelopeId == expectedEnvelopeId)

/-- Theorem 13: Verified A2A encrypted receipts strictly bind both taskId and envelopeId. -/
theorem a2a_receipt_binds_task_and_envelope (expectedTaskId expectedEnvelopeId : String)
    (rcpt : A2aEncryptedReceipt)
    (hok : verifyA2aReceipt expectedTaskId expectedEnvelopeId rcpt = true) :
    rcpt.receiptSigValid = true ∧
    rcpt.receiptTaskId = expectedTaskId ∧
    rcpt.receiptEnvelopeId = expectedEnvelopeId := by
  unfold verifyA2aReceipt at hok
  simp only [Bool.and_eq_true, beq_iff_eq] at hok
  exact ⟨hok.1.1, hok.1.2, hok.2⟩

end DeliverySpec.Delegation
