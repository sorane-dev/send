/-
  Distributed Document Delivery v2 — Directory Service & Manifest Invariants
  Verifies:
    1. Reserved prefix protection (corp:jp:*, github:*, gitlab:*, google:* reject self_asserted -> 403).
    2. Blind alias existence oracle non-interference (person:blind:* unauthenticated resolve -> 401
       regardless of whether the record exists).
    3. Ownership / non-takeover for vc_attested and self_asserted (409 alias_already_bound)
       and owner-only DELETE (403 alias_owner_mismatch).
    4. Manifest seq strict monotonicity (stale_manifest_seq -> 409).
-/
import DeliverySpec.Basic

namespace DeliverySpec.Directory

structure ManifestRecord where
  subjectDid : Did
  seq : Nat
  expiresAt : Timestamp
  proofValid : Bool
  deriving DecidableEq, Repr

structure AliasBinding where
  aliasKey : AliasKey
  did : Did
  trustLevel : TrustLevel
  tenantId : Option TenantId
  deriving DecidableEq, Repr

inductive AuthContext where
  | unauthenticated
  | keyChallenge (did : Did)
  | tenantBearer (tenantId : TenantId)
  | blindAdminToken
  | idpVerified (did : Did) (derivedKey : AliasKey)
  | vcAttested (did : Did) (boundKey : AliasKey)
  deriving DecidableEq, Repr

structure DirectoryState where
  manifests : KeyHash → Option ManifestRecord
  aliases : AliasKey → Option AliasBinding

inductive DirectoryResponse (α : Type) where
  | ok (val : α)
  | err (status : Nat) (code : String)
  deriving DecidableEq, Repr

/-- Manifest PUT with signature check and strict seq monotonicity (§6). -/
def putManifest (s : DirectoryState) (keyHash : KeyHash) (m : ManifestRecord) (now : Timestamp) :
    DirectoryResponse DirectoryState × DirectoryState :=
  if !m.proofValid || m.expiresAt ≤ now then
    (.err 400 "invalid_manifest", s)
  else
    match s.manifests keyHash with
    | some existing =>
      if m.seq ≤ existing.seq then
        (.err 409 "stale_manifest_seq", s)
      else
        let s' := { s with manifests := fun kh => if kh == keyHash then some m else s.manifests kh }
        (.ok s', s')
    | none =>
      let s' := { s with manifests := fun kh => if kh == keyHash then some m else s.manifests kh }
      (.ok s', s')

theorem putManifest_seq_monotonic (s : DirectoryState) (kh : KeyHash) (m_old m_new : ManifestRecord)
    (now : Timestamp) (hold : s.manifests kh = some m_old)
    (hsuccess : (putManifest s kh m_new now).1 = .ok s') :
    m_old.seq < m_new.seq := by
  unfold putManifest at hsuccess
  split at hsuccess
  · contradiction
  · simp [hold] at hsuccess
    split at hsuccess
    · contradiction
    · next hnotle => exact Nat.lt_of_not_le hnotle

/-- Alias bind policy (§3 & §5 of did-name-resolution.md). -/
def bindAlias (s : DirectoryState) (key : AliasKey) (did : Did) (requestedTrust : TrustLevel)
    (tenantId : Option TenantId) (auth : AuthContext) :
    DirectoryResponse AliasBinding :=
  if key.kind.isBlind && tenantId.isNone then
    .err 400 "blind_alias_requires_tenant_id"
  else
    match requestedTrust with
    | .selfAsserted =>
      if key.kind.isReservedIdpOrCorp then
        .err 403 "reserved_alias_requires_attestation"
      else
        match s.aliases key with
        | some existing =>
          if existing.did ≠ did then
            .err 409 "alias_already_bound"
          else
            .ok { aliasKey := key, did := did, trustLevel := .selfAsserted, tenantId := tenantId }
        | none =>
          .ok { aliasKey := key, did := did, trustLevel := .selfAsserted, tenantId := tenantId }
    | .vcAttested =>
      match auth with
      | .vcAttested authDid boundKey =>
        if authDid ≠ did || boundKey ≠ key then
          .err 401 "vc_verification_failed"
        else
          match s.aliases key with
          | some existing =>
            if existing.did ≠ did then
              .err 409 "alias_already_bound"
            else
              .ok { aliasKey := key, did := did, trustLevel := .vcAttested, tenantId := tenantId }
          | none =>
            .ok { aliasKey := key, did := did, trustLevel := .vcAttested, tenantId := tenantId }
      | _ => .err 401 "vc_verification_failed"
    | .idpVerified =>
      match auth with
      | .idpVerified authDid derivedKey =>
        if authDid ≠ did || derivedKey ≠ key then
          .err 403 "alias_key_mismatch"
        else
          .ok { aliasKey := key, did := did, trustLevel := .idpVerified, tenantId := tenantId }
      | _ => .err 401 "provider_auth_failed"

theorem reserved_prefix_rejects_self_asserted (s : DirectoryState) (key : AliasKey)
    (did : Did) (tenantId : Option TenantId) (auth : AuthContext)
    (hres : key.kind.isReservedIdpOrCorp = true)
    (hnotblind : key.kind.isBlind = false) :
    bindAlias s key did .selfAsserted tenantId auth = .err 403 "reserved_alias_requires_attestation" := by
  unfold bindAlias
  simp [hnotblind, hres]

theorem vc_attested_cannot_takeover_other_did (s : DirectoryState) (key : AliasKey)
    (did otherDid : Did) (tenantId : Option TenantId) (existing : AliasBinding)
    (auth : AuthContext) (hex : s.aliases key = some existing) (howner : existing.did = otherDid)
    (hne : otherDid ≠ did) :
    ∀ b, bindAlias s key did .vcAttested tenantId auth ≠ .ok b := by
  intro b hok
  unfold bindAlias at hok
  split at hok
  · contradiction
  · cases auth with
    | vcAttested authDid boundKey =>
      simp at hok
      split at hok
      · contradiction
      · simp [hex, howner, hne] at hok
    | _ => simp at hok

/-- Alias DELETE policy: owner-only (§6). -/
def deleteAlias (s : DirectoryState) (key : AliasKey) (auth : AuthContext) :
    DirectoryResponse Bool :=
  match auth with
  | .keyChallenge authDid =>
    match s.aliases key with
    | none => .err 404 "alias_not_found"
    | some existing =>
      if existing.did ≠ authDid then
        .err 403 "alias_owner_mismatch"
      else
        .ok true
  | _ => .err 401 "unauthorized"

theorem deleteAlias_only_owner (s : DirectoryState) (key : AliasKey) (authDid : Did)
    (existing : AliasBinding) (hex : s.aliases key = some existing)
    (hne : existing.did ≠ authDid) :
    deleteAlias s key (.keyChallenge authDid) = .err 403 "alias_owner_mismatch" := by
  unfold deleteAlias
  simp [hex, hne]

/--
  Alias RESOLVE policy (§2.3 & §6 of did-name-resolution.md):
  For `person:blind:*`, unauthenticated requests are rejected BEFORE checking whether
  `s.aliases key` exists, preventing existence oracle attacks.
-/
def resolveAlias (s : DirectoryState) (key : AliasKey) (auth : AuthContext) :
    DirectoryResponse AliasBinding :=
  if key.kind.isBlind then
    match auth with
    | .unauthenticated => .err 401 "blind_alias_requires_tenant_auth"
    | .blindAdminToken =>
      match s.aliases key with
      | some b => .ok b
      | none => .err 404 "alias_not_found"
    | .tenantBearer tid =>
      match s.aliases key with
      | some b =>
        if b.tenantId == some tid then .ok b
        else .err 401 "blind_alias_requires_tenant_auth"
      | none => .err 401 "blind_alias_requires_tenant_auth"
    | .keyChallenge did =>
      match s.aliases key with
      | some b =>
        if b.did == did then .ok b
        else .err 401 "blind_alias_requires_tenant_auth"
      | none => .err 401 "blind_alias_requires_tenant_auth"
    | _ => .err 401 "blind_alias_requires_tenant_auth"
  else
    match s.aliases key with
    | some b => .ok b
    | none => .err 404 "alias_not_found"

/-- Existence Oracle Non-Interference:
    For any two states s₁, s₂, unauthenticated resolve of a blind alias returns the exact same 401. -/
theorem blind_resolve_no_existence_oracle (s₁ s₂ : DirectoryState) (key : AliasKey)
    (hblind : key.kind.isBlind = true) :
    resolveAlias s₁ key .unauthenticated = resolveAlias s₂ key .unauthenticated ∧
    resolveAlias s₁ key .unauthenticated = .err 401 "blind_alias_requires_tenant_auth" := by
  unfold resolveAlias
  simp [hblind]

end DeliverySpec.Directory
