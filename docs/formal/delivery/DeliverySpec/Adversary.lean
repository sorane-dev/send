/-
  Distributed Document Delivery v2 — Dolev-Yao Active Network Adversary Model
  Verifies:
    1. No Impersonation: An uncompromised sender's identity cannot be forged by replaying,
       rewrapping, or tampering with outer COSE_Encrypt or External AAD.
    2. No Misdelivery: An envelope sealed by an honest sender for `intendedRecipient`
       cannot be accepted by `otherRecipient ≠ intendedRecipient`, even if an active
       adversary intercepts and replays it to `otherRecipient`'s bucket.
-/
import DeliverySpec.Basic

namespace DeliverySpec.Adversary

structure InnerSign1 where
  signedBy : Did
  aadSender : Did
  aadRecipient : Did
  aadDocId : String
  payload : String
  deriving DecidableEq, Repr

structure NetworkPacket where
  bucket : KeyHash
  outerWrappedFor : Did
  outerAadSender : Did
  outerAadRecipient : Did
  outerAadDocId : String
  inner : InnerSign1
  deriving DecidableEq, Repr

/-- An honest Sign1 has `signedBy == aadSender` (unforgeable without sender's private key). -/
def honestInnerValid (s : InnerSign1) (compromised : Did → Bool) : Prop :=
  s.signedBy = s.aadSender ∨ compromised s.aadSender = true

/-- Honest recipient verification (`openDeliveryEnvelope` in protocol/delivery-envelope.ts). -/
def honestReceive (pkt : NetworkPacket) (receiverDid : Did) (expectedDocId : String) : Bool :=
  pkt.outerWrappedFor == receiverDid &&
  pkt.outerAadRecipient == receiverDid &&
  pkt.outerAadDocId == expectedDocId &&
  pkt.inner.aadRecipient == receiverDid &&
  pkt.inner.aadDocId == expectedDocId &&
  pkt.inner.signedBy == pkt.inner.aadSender &&
  pkt.outerAadSender == pkt.inner.aadSender

/-- What an active Dolev-Yao adversary can derive from an intercepted set of honest packets. -/
inductive AdversaryDerivable (honestSent : List NetworkPacket) (compromised : Did → Bool) :
    NetworkPacket → Prop where
  | intercept {pkt} : pkt ∈ honestSent → AdversaryDerivable honestSent compromised pkt
  | replayToBucket {pkt} (newBucket : KeyHash) :
      AdversaryDerivable honestSent compromised pkt →
      AdversaryDerivable honestSent compromised { pkt with bucket := newBucket }
  | rewrapOuter {pkt} (newWrappedFor : Did) (newAadSender newAadRec : Did) (newDoc : String) :
      AdversaryDerivable honestSent compromised pkt →
      AdversaryDerivable honestSent compromised {
        bucket := pkt.bucket
        outerWrappedFor := newWrappedFor
        outerAadSender := newAadSender
        outerAadRecipient := newAadRec
        outerAadDocId := newDoc
        inner := pkt.inner
      }
  | forgeWithCompromisedKey (bucket : KeyHash) (sender rec : Did) (doc payload : String) :
      compromised sender = true →
      AdversaryDerivable honestSent compromised {
        bucket := bucket
        outerWrappedFor := rec
        outerAadSender := sender
        outerAadRecipient := rec
        outerAadDocId := doc
        inner := {
          signedBy := sender
          aadSender := sender
          aadRecipient := rec
          aadDocId := doc
          payload := payload
        }
      }

/-- Every honestly sent packet has matching inner and outer AAD fields. -/
def HonestSentWellFormed (honestSent : List NetworkPacket) : Prop :=
  ∀ pkt ∈ honestSent,
    pkt.inner.signedBy = pkt.inner.aadSender ∧
    pkt.outerAadRecipient = pkt.inner.aadRecipient ∧
    pkt.outerAadDocId = pkt.inner.aadDocId ∧
    pkt.outerAadSender = pkt.inner.aadSender

theorem adversary_preserves_inner_origin (honestSent : List NetworkPacket)
    (compromised : Did → Bool) (_hwf : HonestSentWellFormed honestSent)
    {pkt : NetworkPacket} (hderiv : AdversaryDerivable honestSent compromised pkt) :
    (∃ orig ∈ honestSent, orig.inner = pkt.inner) ∨ compromised pkt.inner.aadSender = true := by
  induction hderiv with
  | intercept hmem => left; exact ⟨_, hmem, rfl⟩
  | replayToBucket _ _ ih => exact ih
  | rewrapOuter _ _ _ _ _ ih => exact ih
  | forgeWithCompromisedKey _ _ _ _ _ hcomp => right; exact hcomp

/-- Theorem 1 (No Impersonation):
    If `sender` is uncompromised and `honestReceive` accepts a Dolev-Yao-derived packet
    attributing it to `sender`, then `sender` genuinely signed and sent that exact inner payload
    to `receiverDid` for `expectedDocId`. -/
theorem dolev_yao_no_impersonation (honestSent : List NetworkPacket) (compromised : Did → Bool)
    (hwf : HonestSentWellFormed honestSent) (pkt : NetworkPacket)
    (receiverDid : Did) (expectedDocId : String)
    (hderiv : AdversaryDerivable honestSent compromised pkt)
    (huncomp : compromised pkt.inner.aadSender = false)
    (hrecv : honestReceive pkt receiverDid expectedDocId = true) :
    ∃ orig ∈ honestSent,
      orig.inner = pkt.inner ∧
      orig.inner.aadRecipient = receiverDid ∧
      orig.inner.aadDocId = expectedDocId := by
  have horig := adversary_preserves_inner_origin honestSent compromised hwf hderiv
  rcases horig with ⟨orig, hmem, hinner⟩ | hcomp
  · unfold honestReceive at hrecv
    simp only [Bool.and_eq_true, beq_iff_eq] at hrecv
    refine ⟨orig, hmem, hinner, ?_, ?_⟩
    · rw [hinner]; exact hrecv.1.1.1.2
    · rw [hinner]; exact hrecv.1.1.2
  · rw [hcomp] at huncomp
    contradiction

/-- Theorem 2 (No Misdelivery):
    If an uncompromised sender only sent packets for `intendedRecipient`, no adversary
    replay or outer-rewrap can cause `honestReceive` to accept any packet for
    `otherRecipient ≠ intendedRecipient`. -/
theorem dolev_yao_no_misdelivery (honestSent : List NetworkPacket) (compromised : Did → Bool)
    (hwf : HonestSentWellFormed honestSent) (intendedRecipient otherRecipient : Did)
    (hne : intendedRecipient ≠ otherRecipient)
    (hall : ∀ orig ∈ honestSent, orig.inner.aadRecipient = intendedRecipient)
    (pkt : NetworkPacket) (expectedDocId : String)
    (hderiv : AdversaryDerivable honestSent compromised pkt)
    (huncomp : compromised pkt.inner.aadSender = false) :
    honestReceive pkt otherRecipient expectedDocId = false := by
  by_cases h : honestReceive pkt otherRecipient expectedDocId = true
  · exfalso
    rcases dolev_yao_no_impersonation honestSent compromised hwf pkt otherRecipient expectedDocId hderiv huncomp h with
      ⟨orig, hmem, _, hrec⟩
    have h1 := hall orig hmem
    rw [h1] at hrec
    exact hne hrec.1
  · exact Bool.eq_false_iff.mpr h

end DeliverySpec.Adversary
