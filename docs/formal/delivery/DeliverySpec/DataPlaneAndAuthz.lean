/-
  Distributed Document Delivery v2 — Data Plane, Pull Quarantine, OID4VP & WebRTC Signaling
  Verifies:
    1. Chunked AEAD Integrity: reordering or truncation of chunks is rejected.
    2. Sender-Hosted Pull Quarantine: unverified senders never trigger automatic `blob_url` fetch.
    3. OID4VP Authorization: prevents nonce replay, key-binding mismatch, and cross-verifier (`aud`) replay.
    4. WebRTC Signaling: enforces `call_id` binding and `expires_at` freshness.
-/
import DeliverySpec.Basic

namespace DeliverySpec.DataPlaneAndAuthz

/-- 1. Chunked AEAD Stream Integrity (§5.3). -/
structure EncryptedChunk where
  docId : String
  chunkIndex : Nat
  isLast : Bool
  tagValid : Bool
  deriving DecidableEq, Repr

def verifyChunk (c : EncryptedChunk) (expectedDocId : String) (expectedIndex : Nat) : Bool :=
  c.tagValid && c.docId == expectedDocId && c.chunkIndex == expectedIndex

def verifyChunkStreamAux (chunks : List EncryptedChunk) (expectedDocId : String)
    (expectedIndex : Nat) (seenLast : Bool) : Bool :=
  match chunks with
  | [] => seenLast
  | c :: rest =>
    if seenLast then
      false -- No trailing chunks allowed after isLast = true
    else if verifyChunk c expectedDocId expectedIndex then
      verifyChunkStreamAux rest expectedDocId (expectedIndex + 1) c.isLast
    else
      false

def verifyChunkStream (chunks : List EncryptedChunk) (expectedDocId : String) : Bool :=
  verifyChunkStreamAux chunks expectedDocId 0 false

theorem empty_stream_rejected (docId : String) :
    verifyChunkStream [] docId = false := by
  rfl

theorem chunk_reorder_rejected (c0 c1 : EncryptedChunk) (rest : List EncryptedChunk)
    (docId : String) (hne : c0.chunkIndex ≠ 0) :
    verifyChunkStream (c0 :: c1 :: rest) docId = false := by
  unfold verifyChunkStream verifyChunkStreamAux verifyChunk
  have hbeq : (c0.chunkIndex == 0) = false := beq_false_of_ne hne
  simp [hbeq]

theorem verifyChunkStreamAux_rejects_misindexed_chunk
    (pre suf : List EncryptedChunk) (c : EncryptedChunk)
    (docId : String) (idx : Nat) (seenLast : Bool)
    (hne : c.chunkIndex ≠ idx + pre.length) :
    verifyChunkStreamAux (pre ++ c :: suf) docId idx seenLast = false := by
  induction pre generalizing idx seenLast with
  | nil =>
    simp only [List.nil_append, List.length_nil, Nat.add_zero] at hne ⊢
    unfold verifyChunkStreamAux
    cases seenLast with
    | true => simp
    | false =>
      unfold verifyChunk
      have hbeq : (c.chunkIndex == idx) = false := beq_false_of_ne hne
      simp [hbeq]
  | cons p rest ih =>
    simp only [List.cons_append, List.length_cons] at hne ⊢
    unfold verifyChunkStreamAux
    cases seenLast with
    | true => simp
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      split
      · have hne' : c.chunkIndex ≠ (idx + 1) + rest.length := by omega
        exact ih (idx + 1) p.isLast hne'
      · rfl

/-- Generalized mid-stream chunk reordering / index-mismatch rejection at any position `pre.length`. -/
theorem chunk_reorder_anywhere_rejected
    (pre suf : List EncryptedChunk) (c : EncryptedChunk) (docId : String)
    (hne : c.chunkIndex ≠ pre.length) :
    verifyChunkStream (pre ++ c :: suf) docId = false := by
  unfold verifyChunkStream
  have hne' : c.chunkIndex ≠ 0 + pre.length := by omega
  exact verifyChunkStreamAux_rejects_misindexed_chunk pre suf c docId 0 false hne'

/-- Swapping any two adjacent chunks mid-stream (`b` before `a` with `b.chunkIndex = pre.length + 1`)
    is rejected regardless of prefix length. -/
theorem chunk_midstream_swap_rejected
    (pre suf : List EncryptedChunk) (a b : EncryptedChunk) (docId : String)
    (hb : b.chunkIndex = pre.length + 1) :
    verifyChunkStream (pre ++ b :: a :: suf) docId = false := by
  apply chunk_reorder_anywhere_rejected pre (a :: suf) b docId
  omega

theorem truncated_stream_rejected (chunks : List EncryptedChunk) (docId : String)
    (idx : Nat) (hnoLast : ∀ c ∈ chunks, c.isLast = false) :
    verifyChunkStreamAux chunks docId idx false = false := by
  induction chunks generalizing idx with
  | nil => rfl
  | cons c rest ih =>
    unfold verifyChunkStreamAux
    have hc : c.isLast = false := hnoLast c (by simp)
    split
    · contradiction
    · split
      · rw [hc]
        exact ih (idx + 1) (fun x hx => hnoLast x (by simp [hx]))
      · rfl

/-- 2. Sender-Hosted Pull (`blob_url`) Quarantine Non-Interference (§6.4). -/
structure PullPolicy where
  quarantineUnknownSenders : Bool
  minTrustLevel : TrustLevel
  deriving DecidableEq, Repr

def trustSufficient (minLevel actual : TrustLevel) : Bool :=
  match minLevel, actual with
  | .selfAsserted, _ => true
  | .idpVerified, .idpVerified => true
  | .idpVerified, .vcAttested => true
  | .vcAttested, .vcAttested => true
  | _, _ => false

def shouldAutoFetchBlobUrl (policy : PullPolicy) (senderTrust : TrustLevel)
    (userApproved : Bool) (_blobUrl : String) : Bool :=
  if userApproved then
    true
  else if policy.quarantineUnknownSenders then
    trustSufficient policy.minTrustLevel senderTrust
  else
    true

theorem quarantine_blocks_unverified_autofetch (policy : PullPolicy)
    (senderTrust : TrustLevel) (url₁ url₂ : String)
    (hq : policy.quarantineUnknownSenders = true)
    (hinsufficient : trustSufficient policy.minTrustLevel senderTrust = false) :
    shouldAutoFetchBlobUrl policy senderTrust false url₁ = false ∧
    shouldAutoFetchBlobUrl policy senderTrust false url₂ = false := by
  simp [shouldAutoFetchBlobUrl, hq, hinsufficient]

/-- 3. OID4VP Authorization for Pull Access & Push Presign (§6.6). -/
structure Oid4vpRequest where
  verifierDid : Did
  nonce : String
  expiresAt : Timestamp
  acceptedVcTypes : List String
  deriving DecidableEq, Repr

structure Oid4vpResponse where
  requesterDid : Did
  cnfDid : Did
  audDid : Did
  nonce : String
  vcType : String
  sigValid : Bool
  deriving DecidableEq, Repr

def verifyOid4vpAuthz (req : Oid4vpRequest) (resp : Oid4vpResponse)
    (now : Timestamp) (seenNonces : List String) : Bool :=
  resp.sigValid &&
  resp.nonce == req.nonce &&
  !(req.nonce ∈ seenNonces) &&
  now < req.expiresAt &&
  resp.cnfDid == resp.requesterDid &&
  resp.audDid == req.verifierDid &&
  (req.acceptedVcTypes.isEmpty || resp.vcType ∈ req.acceptedVcTypes)

theorem oid4vp_no_replay (req : Oid4vpRequest) (resp : Oid4vpResponse)
    (now : Timestamp) (seenNonces : List String) (hseen : req.nonce ∈ seenNonces) :
    verifyOid4vpAuthz req resp now seenNonces = false := by
  unfold verifyOid4vpAuthz
  simp [hseen]

theorem oid4vp_no_cross_verifier_replay (req : Oid4vpRequest) (resp : Oid4vpResponse)
    (now : Timestamp) (seenNonces : List String) (hne : resp.audDid ≠ req.verifierDid) :
    verifyOid4vpAuthz req resp now seenNonces = false := by
  unfold verifyOid4vpAuthz
  have hbeq : (resp.audDid == req.verifierDid) = false := beq_false_of_ne hne
  simp [hbeq]

theorem oid4vp_requires_key_binding (req : Oid4vpRequest) (resp : Oid4vpResponse)
    (now : Timestamp) (seenNonces : List String) (hne : resp.cnfDid ≠ resp.requesterDid) :
    verifyOid4vpAuthz req resp now seenNonces = false := by
  unfold verifyOid4vpAuthz
  have hbeq : (resp.cnfDid == resp.requesterDid) = false := beq_false_of_ne hne
  simp [hbeq]

/-- 4. WebRTC Ephemeral Signaling Freshness & Call-ID Binding (§6.5). -/
structure WebRtcSignal where
  recipientDid : Did
  callId : String
  expiresAt : Timestamp
  sigValid : Bool
  deriving DecidableEq, Repr

def verifyWebRtcSignal (sig : WebRtcSignal) (expectedRecipient : Did)
    (expectedCallId : String) (now : Timestamp) : Bool :=
  sig.sigValid &&
  sig.recipientDid == expectedRecipient &&
  sig.callId == expectedCallId &&
  now < sig.expiresAt

theorem webrtc_expired_signal_rejected (sig : WebRtcSignal) (rec : Did)
    (cid : String) (now : Timestamp) (hexp : sig.expiresAt ≤ now) :
    verifyWebRtcSignal sig rec cid now = false := by
  unfold verifyWebRtcSignal
  simp [Nat.not_lt.mpr hexp]

theorem webrtc_cross_call_rejected (sig : WebRtcSignal) (rec : Did)
    (cid : String) (now : Timestamp) (hne : sig.callId ≠ cid) :
    verifyWebRtcSignal sig rec cid now = false := by
  unfold verifyWebRtcSignal
  have hbeq : (sig.callId == cid) = false := beq_false_of_ne hne
  simp [hbeq]

/- 5. Relay Admission Security Invariants (§6.2–§6.4). -/

/-- 5a. POST /submit MUST verify `SHA-256(cose_bytes) == envelope_id` before accepting or issuing receipts. -/
def acceptSubmitAndIssueReceipt (claimedId actualDigest : EnvelopeId) : Bool :=
  claimedId == actualDigest

theorem submit_envelope_hash_mismatch_rejected (claimed actual : EnvelopeId)
    (hne : claimed ≠ actual) :
    acceptSubmitAndIssueReceipt claimed actual = false := by
  unfold acceptSubmitAndIssueReceipt
  exact beq_false_of_ne hne

/-- 5b. Notification subscription SSRF & amplification DoS cap (§6.2). -/
structure NotificationEndpoint where
  isHttps : Bool
  isPrivateOrLoopback : Bool
  isAllowlisted : Bool
  deriving DecidableEq, Repr

def MAX_SUBSCRIPTIONS_PER_BUCKET : Nat := 8

def acceptNotificationSubscription (ep : NotificationEndpoint) (existingCount : Nat) : Bool :=
  ep.isHttps && !ep.isPrivateOrLoopback && ep.isAllowlisted &&
    existingCount < MAX_SUBSCRIPTIONS_PER_BUCKET

theorem notification_ssrf_blocked (ep : NotificationEndpoint) (n : Nat)
    (hbad : ep.isHttps = false ∨ ep.isPrivateOrLoopback = true) :
    acceptNotificationSubscription ep n = false := by
  unfold acceptNotificationSubscription
  rcases hbad with h1 | h2
  · simp [h1]
  · simp [h2]

theorem notification_cap_enforced (ep : NotificationEndpoint) (n : Nat)
    (hfull : MAX_SUBSCRIPTIONS_PER_BUCKET ≤ n) :
    acceptNotificationSubscription ep n = false := by
  unfold acceptNotificationSubscription
  simp [Nat.not_lt.mpr hfull]

/-- Recheck the destination immediately before sending. Redirects are rejected. -/
def maySendNotification (ep : NotificationEndpoint) (isRedirect : Bool) : Bool :=
  ep.isHttps && !ep.isPrivateOrLoopback && ep.isAllowlisted && !isRedirect

theorem notification_unlisted_not_sent (ep : NotificationEndpoint) (redirect : Bool)
    (hunlisted : ep.isAllowlisted = false) :
    maySendNotification ep redirect = false := by
  simp [maySendNotification, hunlisted]

theorem notification_redirect_not_followed (ep : NotificationEndpoint) :
    maySendNotification ep true = false := by
  simp [maySendNotification]

/-- A delivery receipt requires removal by this ACK and the original recipient. -/
def mayIssueDeliveryReceipt (removed : List EnvelopeId) (id : EnvelopeId)
    (caller recipient : KeyHash) : Bool :=
  decide (id ∈ removed) && caller == recipient

theorem unrelated_ack_receipt_rejected (removed : List EnvelopeId) (id : EnvelopeId)
    (caller recipient : KeyHash) (hmissing : id ∉ removed) :
    mayIssueDeliveryReceipt removed id caller recipient = false := by
  simp [mayIssueDeliveryReceipt, hmissing]

theorem receipt_recipient_mismatch_rejected (removed : List EnvelopeId) (id : EnvelopeId)
    (caller recipient : KeyHash) (hne : caller ≠ recipient) :
    mayIssueDeliveryReceipt removed id caller recipient = false := by
  simp [mayIssueDeliveryReceipt, hne]

/-- 5c. Fallback GET /blobs/:id requires owner or authorized recipient (§6.4). -/
def authorizeBlobRead (owner : KeyHash) (recipients : List KeyHash)
    (caller : Option KeyHash) : Bool :=
  match caller with
  | none => false
  | some c => c == owner || c ∈ recipients

theorem fallback_blob_get_requires_authz (owner : KeyHash) (recipients : List KeyHash)
    (caller : Option KeyHash)
    (hunauth : caller = none ∨ ∃ c, caller = some c ∧ c ≠ owner ∧ c ∉ recipients) :
    authorizeBlobRead owner recipients caller = false := by
  rcases hunauth with rfl | ⟨c, rfl, hne, hnotmem⟩
  · rfl
  · unfold authorizeBlobRead
    have hbeq : (c == owner) = false := beq_false_of_ne hne
    simp [hbeq, hnotmem]

/-- 5d. WebSocket auth forbids URL query tokens and requires initial-frame proof (§6.2). -/
inductive WsAuthSource where
  | queryParam
  | initialFrame
  deriving DecidableEq, Repr

def acceptWsAuth (src : WsAuthSource) (proofValid : Bool) : Bool :=
  match src with
  | .queryParam => false
  | .initialFrame => proofValid

theorem ws_query_token_forbidden (proofValid : Bool) :
    acceptWsAuth .queryParam proofValid = false := by
  rfl

end DeliverySpec.DataPlaneAndAuthz
