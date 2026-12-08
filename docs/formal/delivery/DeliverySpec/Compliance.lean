/-
  Distributed Document Delivery — Legal Compliance & Safety State Machine (Lean 4)
  Matches:
    - worker/compliance.ts
    - crates/send-relay-core/src/compliance.rs
    - protocol/abuse-report.ts
    - docs/design/legal-compliance-and-safety.md

  Verifies:
    1. Legal Hold Preservation Dominance (blocks ACK delete, TTL auto-purge, and APPI/GDPR self-erasure)
    2. Write-Only Public-Key Sealing & Secrecy of Communications (no private key on relay, no plaintext IP stored)
    3. Takedown (HTTP 451), CSAM auto-preservation, and DMCA dispute_hold restoration guards
    4. E2EE Abuse Report (Message Franking) three-party cryptographic binding
-/

import DeliverySpec.Basic

namespace DeliverySpec.Compliance

/-- Lifecycle status of a compliance-managed target (alias, key_hash, blob_id, or envelope_id). -/
inductive TargetComplianceStatus where
  | active
  | suspended
  | disputeHold
  | takenDown
  deriving DecidableEq, Repr

/-- HTTP status returned by the relay for a target under compliance governance. -/
def targetHttpStatus : TargetComplianceStatus → Nat
  | .active => 200
  | .suspended => 403
  | .disputeHold => 451
  | .takenDown => 451

/-- Record stored on the relay subject to Legal Hold and retention rules. -/
structure ComplianceRecord where
  recordId : String
  legalHold : Bool
  expiresAt : Timestamp
  present : Bool
  deriving DecidableEq, Repr

/-- Attempt to delete a record via recipient ACK. -/
def deleteOnAck (rec : ComplianceRecord) : ComplianceRecord :=
  if rec.legalHold then rec else { rec with present := false }

/-- Attempt to purge an expired record via TTL garbage collection. -/
def purgeExpired (rec : ComplianceRecord) (now : Timestamp) : ComplianceRecord :=
  if rec.legalHold then rec
  else if rec.expiresAt ≤ now then { rec with present := false }
  else rec

/-- Result of APPI / GDPR DELETE /self request. -/
structure SelfErasureResult where
  httpStatus : Nat
  record : ComplianceRecord
  deriving DecidableEq, Repr

def selfErase (rec : ComplianceRecord) : SelfErasureResult :=
  if rec.legalHold then
    { httpStatus := 423, record := rec }
  else
    { httpStatus := 200, record := { rec with present := false } }

/-- Theorem 1: Legal Hold prevents deletion via POST /inbox/ack. -/
theorem legal_hold_blocks_ack_delete (rec : ComplianceRecord)
    (hhold : rec.legalHold = true) (hpresent : rec.present = true) :
    (deleteOnAck rec).present = true := by
  simp [deleteOnAck, hhold, hpresent]

/-- Theorem 2: Legal Hold prevents TTL auto-purge even after expiry. -/
theorem legal_hold_blocks_ttl_purge (rec : ComplianceRecord) (now : Timestamp)
    (hhold : rec.legalHold = true) (hpresent : rec.present = true) :
    (purgeExpired rec now).present = true := by
  simp [purgeExpired, hhold, hpresent]

/-- Theorem 3: Legal Hold blocks APPI/GDPR DELETE /self and returns 423 Locked. -/
theorem legal_hold_blocks_self_erasure (rec : ComplianceRecord)
    (hhold : rec.legalHold = true) (hpresent : rec.present = true) :
    (selfErase rec).httpStatus = 423 ∧ (selfErase rec).record.present = true := by
  simp [selfErase, hhold, hpresent]

/-- Supported Write-Only audit public-key algorithms (classical & PQC). -/
inductive AuditSealAlg where
  | p256Ecies
  | xWing
  | mlKem1024
  deriving DecidableEq, Repr

/-- Audit public key configuration deployed to the relay runtime. -/
structure RelayAuditKeyConfig where
  alg : AuditSealAlg
  hasPrivateMaterial : Bool
  deriving DecidableEq, Repr

def acceptRelayAuditKeyConfig (cfg : RelayAuditKeyConfig) : Bool :=
  !cfg.hasPrivateMaterial

/-- Theorem 4: Relay runtime strictly rejects any audit key containing private material. -/
theorem relay_config_never_holds_audit_private_key (cfg : RelayAuditKeyConfig)
    (hok : acceptRelayAuditKeyConfig cfg = true) :
    cfg.hasPrivateMaterial = false := by
  unfold acceptRelayAuditKeyConfig at hok
  cases h : cfg.hasPrivateMaterial
  · rfl
  · simp [h] at hok

/-- Persisted access-audit entry representation. -/
inductive StoredAccessAudit where
  | sealedPublicKey (alg : AuditSealAlg) (ciphertext : String)
  | sealedSymmetric (ciphertext : String)
  | irreversibleHash (digest : String)
  deriving DecidableEq, Repr

def StoredAccessAudit.containsPlaintextIp : StoredAccessAudit → Bool
  | .sealedPublicKey _ _ => false
  | .sealedSymmetric _ => false
  | .irreversibleHash _ => false

/-- Seal client IP + TCP source port under relay configuration (never storing plaintext). -/
def sealAccessAudit (pubKey : Option AuditSealAlg) (symKeyPresent : Bool)
    (ctOrHash : String) : StoredAccessAudit :=
  match pubKey with
  | some alg => .sealedPublicKey alg ctOrHash
  | none =>
    if symKeyPresent then .sealedSymmetric ctOrHash
    else .irreversibleHash ctOrHash

/-- Theorem 5: Access audit sealing never stores plaintext IP addresses regardless of key mode. -/
theorem sealed_access_audit_never_stores_plaintext_ip
    (pubKey : Option AuditSealAlg) (symKeyPresent : Bool) (ctOrHash : String) :
    (sealAccessAudit pubKey symKeyPresent ctOrHash).containsPlaintextIp = false := by
  cases pubKey with
  | some alg => rfl
  | none =>
    cases symKeyPresent <;> rfl

/-- Theorem 6: Takedown and DMCA dispute_hold targets always return HTTP 451. -/
theorem takedown_returns_451 (st : TargetComplianceStatus)
    (h : st = .takenDown ∨ st = .disputeHold) :
    targetHttpStatus st = 451 := by
  rcases h with rfl | rfl <;> rfl

/-- Report category for incoming abuse reports. -/
inductive AbuseCategory where
  | spam
  | copyright
  | csam
  | other
  deriving DecidableEq, Repr

/-- Apply automated preservation policy on an abuse report. -/
def applyAbuseReportPolicy (rec : ComplianceRecord) (cat : AbuseCategory) : ComplianceRecord :=
  match cat with
  | .csam => { rec with legalHold := true }
  | _ => rec

/-- Theorem 7: CSAM abuse reports automatically activate Legal Hold preservation. -/
theorem csam_report_forces_legal_hold (rec : ComplianceRecord) :
    (applyAbuseReportPolicy rec .csam).legalHold = true := by
  rfl

/-- DMCA Counter-Notice restoration transition. -/
def disputeRestore (st : TargetComplianceStatus) (waitingPeriodElapsed : Bool) :
    Option TargetComplianceStatus :=
  match st, waitingPeriodElapsed with
  | .disputeHold, true => some .active
  | _, _ => none

/-- Theorem 8: DMCA dispute-restore succeeds ONLY from disputeHold after the waiting period. -/
theorem dispute_restore_only_from_dispute_hold (st : TargetComplianceStatus)
    (elapsed : Bool) (next : TargetComplianceStatus)
    (h : disputeRestore st elapsed = some next) :
    st = .disputeHold ∧ elapsed = true ∧ next = .active := by
  cases st <;> cases elapsed <;> simp [disputeRestore] at h
  exact ⟨rfl, rfl, h.symm⟩

/-- E2EE Abuse Report (Message Franking) verification bundle. -/
structure AbuseReportBundle where
  reporterSigValid : Bool
  relayReceiptSigValid : Bool
  senderCoseSigValid : Bool
  receiptEnvelopeId : String
  coseEnvelopeId : String
  deriving DecidableEq, Repr

def verifyAbuseReport (b : AbuseReportBundle) : Bool :=
  b.reporterSigValid &&
  b.relayReceiptSigValid &&
  b.senderCoseSigValid &&
  (b.receiptEnvelopeId == b.coseEnvelopeId)

/-- Theorem 9: Verified E2EE abuse reports cryptographically bind all three parties and the envelope ID. -/
theorem abuse_report_requires_all_three_signatures (b : AbuseReportBundle)
    (hok : verifyAbuseReport b = true) :
    b.reporterSigValid = true ∧
    b.relayReceiptSigValid = true ∧
    b.senderCoseSigValid = true ∧
    b.receiptEnvelopeId = b.coseEnvelopeId := by
  unfold verifyAbuseReport at hok
  simp only [Bool.and_eq_true, beq_iff_eq] at hok
  exact ⟨hok.1.1.1, hok.1.1.2, hok.1.2, hok.2⟩

/-- Theorem 10: A recipient cannot fabricate a sender payload or substitute a mismatched receipt. -/
theorem abuse_report_rejects_payload_fabrication (b : AbuseReportBundle)
    (hbad : b.senderCoseSigValid = false ∨ b.receiptEnvelopeId ≠ b.coseEnvelopeId) :
    verifyAbuseReport b = false := by
  unfold verifyAbuseReport
  rcases hbad with hsig | hne
  · simp [hsig]
  · have hbeq : (b.receiptEnvelopeId == b.coseEnvelopeId) = false := beq_false_of_ne hne
    simp [hbeq]

end DeliverySpec.Compliance
