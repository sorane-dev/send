/-
  Distributed Document Delivery v2 — DID Management, Pairwise Anti-Spam & Social Graph (Lean 4)
  Matches:
    - docs/design/did-management-and-social-graph.md
    - docs/design/did-management-and-social-graph-ja.md
  Verifies the generalized 2-primitive (Invite / Knock) x 3-axis model:
    1. Establishment primitive soundness (bounded Invite uses, single-use replay, expiry,
       multi-use Invite Pairwise upgrade, Knock-to-Pairwise upgrade responder/session/manifest
       binding, sensitive Knock anti-phishing).
    2. Orthogonal guards (Anchor signature binding, active introducer + valid endorsement
       signature, no endorsement trust escalation, role-restricted key scoping, high-privacy
       Push isolation).
    3. Contact/Channel Graph state machine & multi-device sync convergence
       (localized revocation blast radius, terminal rejection, 5-state Revocation-Wins
       Join-Semilattice, orthogonal LWW muted toggle).
    4. Unified Profile E Delegation x Social Graph integration (`DelegationScope.channelEstablish`,
       target anchor scoping, Principal encryption key binding, root-only op isolation,
       Principal-only notifications, delegate key retirement).
-/
import DeliverySpec.Basic
import DeliverySpec.Delegation

namespace DeliverySpec.SocialGraph

open DeliverySpec

/-! ## Core Types (2 Primitives x 3 Axes) -/

inductive ChannelKind where
  | relationship
  | thread
  deriving DecidableEq, Repr

inductive EstablishmentPrimitive where
  | invite
  | knock
  deriving DecidableEq, Repr

inductive PrivacyTier where
  | standard
  | high
  deriving DecidableEq, Repr

/-- Monotonic 5-state channel lifecycle (muted is tracked orthogonally via LWW `MuteState`). -/
inductive ChannelStatus where
  | invited
  | pendingVerification
  | active
  | archived
  | revoked
  deriving DecidableEq, Repr

structure MuteState where
  muted : Bool
  updatedAt : Timestamp
  deriving DecidableEq, Repr

inductive KeyScope where
  | personal
  | orgDuty
  | roleRestricted (allowedRoles : List String)
  deriving DecidableEq, Repr

structure ChannelEntry where
  channelId : String
  bucket : KeyHash
  kind : ChannelKind
  status : ChannelStatus
  mute : MuteState
  privacyTier : PrivacyTier
  deriving DecidableEq, Repr

def ChannelStatus.isActiveForEndorsement : ChannelStatus → Bool
  | .active => true
  | _ => false

def canAcceptDelivery (ch : ChannelEntry) : Bool :=
  ch.status == .active

def hasActiveChannel (graph : List ChannelEntry) (cid : String) : Bool :=
  graph.any (fun ch => ch.channelId == cid && ch.status.isActiveForEndorsement)

/-! ## Layer 1 & 2A: Invite Primitive, Attestation Guards & Multi-Use Pairwise Upgrade -/

structure InviteState where
  inviteNonce : String
  inviterDid : Did
  inviterChannelDid : Did
  expiresAt : Timestamp
  maxUses : Nat
  usedCount : Nat
  requiresVerifiedAnchor : Bool
  anchorSigValid : Bool
  anchorTrust : TrustLevel
  requiresEndorsement : Bool
  endorserChannelId : Option String
  endorsementSigValid : Bool
  deriving DecidableEq, Repr

def verifyAnchorGuard (inv : InviteState) : Bool :=
  if inv.requiresVerifiedAnchor then
    inv.anchorSigValid && inv.anchorTrust != .selfAsserted
  else
    true

def verifyEndorsementGuard (inv : InviteState) (graph : List ChannelEntry) : Bool :=
  if inv.requiresEndorsement then
    inv.endorsementSigValid &&
    match inv.endorserChannelId with
    | some cid => hasActiveChannel graph cid
    | none => false
  else
    true

def acceptInvite (inv : InviteState) (graph : List ChannelEntry) (now : Timestamp) :
    Option InviteState :=
  if now ≤ inv.expiresAt &&
     inv.usedCount < inv.maxUses &&
     verifyAnchorGuard inv &&
     verifyEndorsementGuard inv graph then
    some { inv with usedCount := inv.usedCount + 1 }
  else
    none

theorem invite_bounded_uses (inv inv' : InviteState) (graph : List ChannelEntry) (now : Timestamp)
    (hacc : acceptInvite inv graph now = some inv') :
    inv'.usedCount ≤ inv'.maxUses := by
  unfold acceptInvite at hacc
  split at hacc
  · rename_i hcond
    injection hacc with heq
    subst heq
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
    exact Nat.succ_le_of_lt hcond.1.1.2
  · cases hacc

theorem invite_single_use_no_replay (inv : InviteState) (graph : List ChannelEntry)
    (now : Timestamp) (hmax : inv.maxUses = 1) (hused : inv.usedCount = 1) :
    acceptInvite inv graph now = none := by
  unfold acceptInvite
  simp [hmax, hused]

theorem invite_expired_rejected (inv : InviteState) (graph : List ChannelEntry)
    (now : Timestamp) (hexp : inv.expiresAt < now) :
    acceptInvite inv graph now = none := by
  unfold acceptInvite
  have hnotle : ¬ (now ≤ inv.expiresAt) := Nat.not_le.mpr hexp
  simp [hnotle]

theorem anchor_bound_invite_requires_verified_anchor (inv : InviteState)
    (graph : List ChannelEntry) (now : Timestamp)
    (hreq : inv.requiresVerifiedAnchor = true)
    (hbad : inv.anchorSigValid = false ∨ inv.anchorTrust = .selfAsserted) :
    acceptInvite inv graph now = none := by
  unfold acceptInvite verifyAnchorGuard
  rcases hbad with hsig | htrust
  · simp [hreq, hsig]
  · simp [hreq, htrust]

theorem endorsement_requires_active_introducer (inv : InviteState)
    (graph : List ChannelEntry) (now : Timestamp)
    (hreq : inv.requiresEndorsement = true)
    (hnoactive : match inv.endorserChannelId with
      | some cid => hasActiveChannel graph cid = false
      | none => True) :
    acceptInvite inv graph now = none := by
  unfold acceptInvite verifyEndorsementGuard
  cases hcid : inv.endorserChannelId with
  | none => simp [hreq]
  | some cid =>
    rw [hcid] at hnoactive
    simp [hreq, hnoactive]

theorem endorsement_requires_valid_signature (inv : InviteState)
    (graph : List ChannelEntry) (now : Timestamp)
    (hreq : inv.requiresEndorsement = true)
    (hbadsig : inv.endorsementSigValid = false) :
    acceptInvite inv graph now = none := by
  unfold acceptInvite verifyEndorsementGuard
  simp [hreq, hbadsig]

structure MultiUseInviteUpgrade where
  inviteNonce : String
  inviterChannelDid : Did
  upgradedChannelDid : Did
  inviterSigValid : Bool
  deriving DecidableEq, Repr

def verifyMultiUseInviteUpgrade (inv : InviteState) (upg : MultiUseInviteUpgrade) : Bool :=
  upg.inviteNonce == inv.inviteNonce &&
  upg.inviterChannelDid == inv.inviterChannelDid &&
  upg.upgradedChannelDid != inv.inviterChannelDid &&
  upg.inviterSigValid

theorem multi_use_invite_upgrades_to_distinct_channel (inv : InviteState)
    (upg : MultiUseInviteUpgrade)
    (hsame : upg.upgradedChannelDid = inv.inviterChannelDid) :
    verifyMultiUseInviteUpgrade inv upg = false := by
  unfold verifyMultiUseInviteUpgrade
  simp [hsame]

/-! ## Layer 1B: Knock Primitive & Session/Responder-Bound Upgrade -/

structure KnockRequest where
  knockId : String
  initiatorDid : Did
  initiatorChannelDid : Did
  targetAnchorDid : Did
  targetTrust : TrustLevel
  isSensitive : Bool
  policyPassed : Bool
  deriving DecidableEq, Repr

structure KnockUpgradeResponse where
  knockId : String
  responderDid : Did
  responderChannelDid : Did
  boundInitiatorDid : Did
  initiatorSigValid : Bool
  responderSigValid : Bool
  manifestsValid : Bool
  deriving DecidableEq, Repr

def verifyKnockUpgrade (req : KnockRequest) (resp : KnockUpgradeResponse) : Bool :=
  req.policyPassed &&
  (if req.isSensitive then req.targetTrust != .selfAsserted else true) &&
  resp.responderDid == req.targetAnchorDid &&
  req.knockId == resp.knockId &&
  req.initiatorDid == resp.boundInitiatorDid &&
  resp.initiatorSigValid &&
  resp.responderSigValid &&
  resp.manifestsValid

theorem knock_upgrade_binds_responder_to_target_anchor (req : KnockRequest)
    (resp : KnockUpgradeResponse)
    (hne : resp.responderDid ≠ req.targetAnchorDid) :
    verifyKnockUpgrade req resp = false := by
  unfold verifyKnockUpgrade
  have h : (resp.responderDid == req.targetAnchorDid) = false := beq_false_of_ne hne
  simp [h]

theorem knock_upgrade_binds_session_and_peer (req : KnockRequest) (resp : KnockUpgradeResponse)
    (hbad : req.knockId ≠ resp.knockId ∨
            req.initiatorDid ≠ resp.boundInitiatorDid ∨
            resp.initiatorSigValid = false ∨
            resp.responderSigValid = false ∨
            resp.manifestsValid = false) :
    verifyKnockUpgrade req resp = false := by
  unfold verifyKnockUpgrade
  rcases hbad with hkid | hpeer | hisig | hrsig | hman
  · have h : (req.knockId == resp.knockId) = false := beq_false_of_ne hkid
    simp [h]
  · have h : (req.initiatorDid == resp.boundInitiatorDid) = false := beq_false_of_ne hpeer
    simp [h]
  · simp [hisig]
  · simp [hrsig]
  · simp [hman]

theorem sensitive_knock_rejects_self_asserted_target (req : KnockRequest)
    (resp : KnockUpgradeResponse)
    (hsens : req.isSensitive = true) (hself : req.targetTrust = .selfAsserted) :
    verifyKnockUpgrade req resp = false := by
  unfold verifyKnockUpgrade
  simp [hsens, hself]

/-! ## Layer 2B: Endorsement Trust Ceiling, Role-Restricted Keys & Push Privacy Tier -/

/-- Trust level granted purely from a third-party endorsement without direct VC/IdP proof. -/
def trustFromEndorsementOnly (_introducerTrust : TrustLevel) : TrustLevel :=
  .selfAsserted

theorem endorsement_no_trust_escalation (introducerTrust : TrustLevel) :
    trustFromEndorsementOnly introducerTrust ≠ .vcAttested := by
  unfold trustFromEndorsementOnly
  decide

structure RoleEncryptionKey where
  kid : String
  role : String
  retiring : Bool
  deriving DecidableEq, Repr

def selectScopedWrapKeys (scope : KeyScope) (keys : List RoleEncryptionKey) :
    List RoleEncryptionKey :=
  keys.filter (fun k =>
    !k.retiring &&
    match scope with
    | .personal => true
    | .orgDuty => true
    | .roleRestricted allowed => allowed.contains k.role)

theorem role_restricted_thread_excludes_other_roles (allowed : List String)
    (keys : List RoleEncryptionKey) (k : RoleEncryptionKey)
    (hmem : k ∈ selectScopedWrapKeys (.roleRestricted allowed) keys) :
    k.retiring = false ∧ allowed.contains k.role = true := by
  unfold selectScopedWrapKeys at hmem
  rw [List.mem_filter] at hmem
  rcases hmem with ⟨_, hcond⟩
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hcond
  exact hcond

structure PushBinding where
  bucket : KeyHash
  endpoint : String
  deriving DecidableEq, Repr

def registerPushSubscription (existing : List PushBinding) (ch : ChannelEntry)
    (endpoint : String) : Bool :=
  match ch.privacyTier with
  | .standard => true
  | .high =>
    !(existing.any (fun b => b.endpoint == endpoint && b.bucket != ch.bucket))

theorem high_privacy_tier_no_shared_push_endpoint (existing : List PushBinding)
    (ch : ChannelEntry) (b : PushBinding) (endpoint : String)
    (hhigh : ch.privacyTier = .high)
    (hmem : b ∈ existing)
    (hep : b.endpoint = endpoint)
    (hne : b.bucket ≠ ch.bucket) :
    registerPushSubscription existing ch endpoint = false := by
  unfold registerPushSubscription
  rw [hhigh]
  simp only [Bool.not_eq_false', List.any_eq_true, Bool.and_eq_true, beq_iff_eq, bne_iff_ne]
  exact ⟨b, hmem, hep, hne⟩

/-! ## Layer 3: Contact/Channel Graph Revocation, 5-State Lattice & Orthogonal LWW Mute -/

def revokeChannel (graph : List ChannelEntry) (targetId : String) : List ChannelEntry :=
  graph.map (fun ch => if ch.channelId == targetId then { ch with status := .revoked } else ch)

theorem revoke_channel_isolates_blast_radius (graph : List ChannelEntry)
    (targetId : String) (ch : ChannelEntry)
    (hmem : ch ∈ graph) (hne : ch.channelId ≠ targetId) :
    ch ∈ revokeChannel graph targetId := by
  unfold revokeChannel
  rw [List.mem_map]
  refine ⟨ch, hmem, ?_⟩
  have hbeq : (ch.channelId == targetId) = false := beq_false_of_ne hne
  simp [hbeq]

theorem terminated_channel_rejects_delivery (ch : ChannelEntry)
    (hterm : ch.status = .revoked ∨ ch.status = .archived) :
    canAcceptDelivery ch = false := by
  unfold canAcceptDelivery
  rcases hterm with h | h <;> simp [h]

/-- Monotonic rank for multi-device ContactVault lifecycle merge (Revocation Wins). -/
def channelStatusRank : ChannelStatus → Nat
  | .invited => 0
  | .pendingVerification => 1
  | .active => 2
  | .archived => 3
  | .revoked => 4

def channelStatusJoin (a b : ChannelStatus) : ChannelStatus :=
  if channelStatusRank b > channelStatusRank a then b else a

theorem channelStatusJoin_idempotent (a : ChannelStatus) :
    channelStatusJoin a a = a := by
  cases a <;> simp [channelStatusJoin, channelStatusRank]

theorem channelStatusJoin_comm (a b : ChannelStatus) :
    channelStatusJoin a b = channelStatusJoin b a := by
  cases a <;> cases b <;> simp [channelStatusJoin, channelStatusRank]

theorem channelStatusJoin_assoc (a b c : ChannelStatus) :
    channelStatusJoin (channelStatusJoin a b) c =
    channelStatusJoin a (channelStatusJoin b c) := by
  cases a <;> cases b <;> cases c <;> simp [channelStatusJoin, channelStatusRank]

theorem channel_sync_revocation_wins (a : ChannelStatus) :
    channelStatusJoin a .revoked = .revoked ∧ channelStatusJoin .revoked a = .revoked := by
  cases a <;> simp [channelStatusJoin, channelStatusRank]

theorem channel_sync_archived_cannot_reopen_to_active :
    channelStatusJoin .archived .active = .archived ∧
    channelStatusJoin .active .archived = .archived := by
  simp [channelStatusJoin, channelStatusRank]

/-- Orthogonal LWW merge for reversible mute toggle (independent of lifecycle semilattice). -/
def muteJoin (a b : MuteState) : MuteState :=
  if a.updatedAt < b.updatedAt then b else a

theorem mute_toggle_reversible_on_active (t1 t2 : Timestamp) (hlt : t1 < t2) :
    (muteJoin { muted := true, updatedAt := t1 } { muted := false, updatedAt := t2 }).muted =
      false := by
  unfold muteJoin
  simp [hlt]

/-! ## Layer 4: Unified Profile E Delegation x Social Graph Integration -/

inductive ChannelActor where
  | principal (did : Did)
  | delegate (principalDid : Did) (actorDid : Did)
  deriving DecidableEq, Repr

inductive ChannelRootOp where
  | revokePrincipalChannel
  | removePrincipalKey
  | addOrRemoveDelegateKey
  deriving DecidableEq, Repr

/-- Projection of Profile E `AgentDelegationCredential` for proxy channel establishment. -/
structure ProxyChannelDelegation where
  principalDid : Did
  actorDid : Did
  scopes : List Delegation.DelegationScope
  allowedTargetAnchors : List Did
  validFrom : Timestamp
  validUntil : Timestamp
  principalSigValid : Bool
  principalEncKeyBound : Bool
  deriving DecidableEq, Repr

def verifyProxyChannelEstablish (vc : ProxyChannelDelegation) (actorDid : Did)
    (targetAnchor : Did) (now : Timestamp) : Bool :=
  vc.principalSigValid &&
  vc.scopes.contains Delegation.DelegationScope.channelEstablish &&
  vc.actorDid == actorDid &&
  vc.allowedTargetAnchors.contains targetAnchor &&
  vc.validFrom ≤ now &&
  now < vc.validUntil &&
  vc.principalEncKeyBound

theorem proxy_establish_requires_target_and_scope (vc : ProxyChannelDelegation)
    (actorDid targetAnchor : Did) (now : Timestamp)
    (hbad : vc.principalSigValid = false ∨
            vc.scopes.contains Delegation.DelegationScope.channelEstablish = false ∨
            vc.actorDid ≠ actorDid ∨
            vc.allowedTargetAnchors.contains targetAnchor = false ∨
            vc.validUntil ≤ now ∨
            vc.principalEncKeyBound = false) :
    verifyProxyChannelEstablish vc actorDid targetAnchor now = false := by
  unfold verifyProxyChannelEstablish
  rcases hbad with hsig | hscope | hactor | htarget | hexp | hpkey
  · simp [hsig]
  · rw [hscope]; simp
  · have h : (vc.actorDid == actorDid) = false := beq_false_of_ne hactor
    simp [h]
  · rw [htarget]; simp
  · have h : ¬ (now < vc.validUntil) := Nat.not_lt.mpr hexp
    simp [h]
  · simp [hpkey]

def authorizeChannelRootOp (actor : ChannelActor) (_op : ChannelRootOp) : Bool :=
  match actor with
  | .principal _ => true
  | .delegate _ _ => false

theorem delegate_cannot_perform_channel_root_op (principalDid actorDid : Did)
    (op : ChannelRootOp) :
    authorizeChannelRootOp (.delegate principalDid actorDid) op = false := by
  rfl

theorem principal_only_notification_excludes_delegate (keys : List RoleEncryptionKey)
    (k : RoleEncryptionKey) (hdel : k.role = "delegate") :
    k ∉ selectScopedWrapKeys (.roleRestricted ["principal"]) keys := by
  intro hmem
  have h := role_restricted_thread_excludes_other_roles ["principal"] keys k hmem
  rw [hdel] at h
  simp at h

def retireDelegateKey (keys : List RoleEncryptionKey) (delegateKid : String) :
    List RoleEncryptionKey :=
  keys.map (fun k => if k.kid == delegateKid then { k with retiring := true } else k)

theorem removed_delegate_excluded_from_future_wraps (scope : KeyScope)
    (keys : List RoleEncryptionKey) (delegateKid : String) (k : RoleEncryptionKey)
    (hmem : k ∈ selectScopedWrapKeys scope (retireDelegateKey keys delegateKid)) :
    k.kid ≠ delegateKid := by
  unfold selectScopedWrapKeys retireDelegateKey at hmem
  rw [List.mem_filter] at hmem
  rcases hmem with ⟨hmap, hcond⟩
  rw [List.mem_map] at hmap
  rcases hmap with ⟨orig, _, rfl⟩
  intro hkid
  by_cases hmatch : orig.kid == delegateKid
  · simp [hmatch] at hcond
  · simp [hmatch] at hkid
    exact hmatch (beq_iff_eq.mpr hkid)

end DeliverySpec.SocialGraph
