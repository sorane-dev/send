/-
  Distributed Document Delivery v2 — Core Protocol Types (Lean 4)
  Matches:
    - docs/design/distributed-document-delivery.md
    - docs/design/did-name-resolution.md
    - docs/schemas/delivery-protocol-v2.schema.json
-/

namespace DeliverySpec

abbrev Did := String
abbrev KeyHash := String
abbrev EnvelopeId := String
abbrev BlobId := String
abbrev TenantId := String
abbrev Timestamp := Nat

inductive EncryptionAlg where
  | xWing
  | ecdhEsHkdf256
  deriving DecidableEq, Repr

inductive SigningAlg where
  | es256
  | slhDsaSha2_128f
  | fnDsa512
  deriving DecidableEq, Repr

inductive KeyType where
  | ecP256
  | akpXWing
  | akpSlhDsa
  | akpFnDsa
  deriving DecidableEq, Repr

inductive AliasKind where
  | github
  | gitlab
  | googleEmail
  | googleHd
  | corpJp
  | personBlind
  | custom
  deriving DecidableEq, Repr

def AliasKind.isReservedIdpOrCorp : AliasKind → Bool
  | .github | .gitlab | .googleEmail | .googleHd | .corpJp => true
  | .personBlind | .custom => false

def AliasKind.isBlind : AliasKind → Bool
  | .personBlind => true
  | _ => false

structure AliasKey where
  kind : AliasKind
  normalizedValue : String
  deriving DecidableEq, Repr

inductive TrustLevel where
  | vcAttested
  | idpVerified
  | selfAsserted
  deriving DecidableEq, Repr

inductive RelayProvider where
  | cloudflare
  | firebase
  | githubDrop
  | gitlabDrop
  | googledriveDrop
  | govcloud
  | custom
  deriving DecidableEq, Repr

def RelayProvider.isAdHocDrop : RelayProvider → Bool
  | .githubDrop | .gitlabDrop | .googledriveDrop => true
  | _ => false

inductive ThreadStatus where
  | submitted
  | needsClarification
  | escalated
  | resubmitted
  | accepted
  deriving DecidableEq, Repr

inductive ThreadMessageKind where
  | submission
  | validationReport
  | clarificationRequest
  | handoff
  | acceptance
  deriving DecidableEq, Repr

end DeliverySpec
