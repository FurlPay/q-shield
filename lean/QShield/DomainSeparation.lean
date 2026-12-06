/-
  QShield.DomainSeparation
  Machine-checked injectivity of length-prefixed multi-chain withdrawal encoding.
  Matches Rust `qshield_auth::encode_withdrawal_intent` byte framing.
-/

namespace QShield.DomainSeparation

/-- Canonical byte representation of a field encoded with an explicit unary/Nat length header
    followed by exact payload bytes and trailing stream. -/
def encodeChunk (bytes : List Nat) : List Nat :=
  bytes.length :: bytes

/-- Decodes one length-prefixed chunk from a flat stream, returning `(payload, rest)`. -/
def decodeChunk : List Nat → Option (List Nat × List Nat)
  | [] => none
  | len :: rest =>
    if rest.length < len then none
    else some (rest.take len, rest.drop len)

theorem take_drop_append {α : Type} (xs ys : List α) :
    (xs ++ ys).take xs.length = xs ∧ (xs ++ ys).drop xs.length = ys := by
  exact ⟨List.take_left, List.drop_left⟩

theorem decode_encodeChunk (xs tail : List Nat) :
    decodeChunk (encodeChunk xs ++ tail) = some (xs, tail) := by
  simp only [encodeChunk, List.cons_append, decodeChunk, List.length_append]
  have hle : ¬ (xs.length + tail.length < xs.length) := Nat.not_lt.mpr (Nat.le_add_right _ _)
  simp [hle]

/-- Multi-chain Q-SHIELD withdrawal intent structure. -/
structure WithdrawalIntent where
  domainTag : List Nat   -- e.g. ASCII bytes of "FURLPAY-QSHIELD-AUTH-V1"
  chainId   : Nat
  vaultId   : List Nat
  seqNonce  : Nat
  otsIndex  : Nat
  railId    : List Nat
  recipient : List Nat
  amountSat : Nat
  deriving DecidableEq, Repr

/-- Deterministic canonical encoding of a multi-chain withdrawal intent. -/
def encodeIntent (w : WithdrawalIntent) : List Nat :=
  encodeChunk w.domainTag ++
  [w.chainId] ++
  encodeChunk w.vaultId ++
  [w.seqNonce, w.otsIndex] ++
  encodeChunk w.railId ++
  encodeChunk w.recipient ++
  [w.amountSat]

/-- Canonical parser inverting `encodeIntent`. -/
def decodeIntent (stream : List Nat) : Option WithdrawalIntent := do
  let (domainTag, r1) ← decodeChunk stream
  match r1 with
  | chainId :: r2 => do
    let (vaultId, r3) ← decodeChunk r2
    match r3 with
    | seqNonce :: otsIndex :: r4 => do
      let (railId, r5) ← decodeChunk r4
      let (recipient, r6) ← decodeChunk r5
      match r6 with
      | [amountSat] =>
        some {
          domainTag := domainTag
          chainId := chainId
          vaultId := vaultId
          seqNonce := seqNonce
          otsIndex := otsIndex
          railId := railId
          recipient := recipient
          amountSat := amountSat
        }
      | _ => none
    | _ => none
  | _ => none

theorem decode_encodeIntent (w : WithdrawalIntent) :
    decodeIntent (encodeIntent w) = some w := by
  simp only [encodeIntent, decodeIntent, List.append_assoc, List.cons_append, List.nil_append,
    Bind.bind, Option.bind, decode_encodeChunk]

/-- Main Domain-Separation Theorem: No two distinct withdrawal intents across different chains,
    vaults, sequence numbers, OTS leaf indices, payment rails, recipients, or amounts
    can ever produce colliding pre-image byte streams. -/
theorem encodeIntent_injective {w₁ w₂ : WithdrawalIntent}
    (h : encodeIntent w₁ = encodeIntent w₂) : w₁ = w₂ := by
  have hdec : decodeIntent (encodeIntent w₁) = decodeIntent (encodeIntent w₂) :=
    congrArg decodeIntent h
  rw [decode_encodeIntent w₁, decode_encodeIntent w₂] at hdec
  exact Option.some.inj hdec

end QShield.DomainSeparation
