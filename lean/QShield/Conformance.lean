/-
  QShield.Conformance
  Machine-checked exact little-endian (u32 LE / u64 LE) canonical wire encoding matching
  Rust (`qshield_auth::WithdrawalIntent::canonical_bytes`), C++20 (`qshield_diff`), and
  Python (`qshield.canonical.canonical_bytes`) bit-for-bit.
-/

import QShield.DomainSeparation

namespace QShield.Conformance

/-- Encode `n` in exact little-endian base-256 representation of width `k` octets. -/
def encodeLE : Nat → Nat → List Nat
  | 0, _ => []
  | k + 1, n => (n % 256) :: encodeLE k (n / 256)

/-- Decode little-endian octet list back into a `Nat`. -/
def decodeLE : List Nat → Nat
  | [] => 0
  | b :: bs => b + 256 * decodeLE bs

theorem encodeLE_length (k n : Nat) : (encodeLE k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [encodeLE, ih]

theorem decodeLE_encodeLE (k n : Nat) (h : n < 256 ^ k) :
    decodeLE (encodeLE k n) = n := by
  induction k generalizing n with
  | zero =>
    simp only [Nat.pow_zero] at h
    have h0 : n = 0 := Nat.lt_one_iff.mp h
    subst h0
    rfl
  | succ k ih =>
    simp only [encodeLE, decodeLE]
    have hp : n / 256 < 256 ^ k := by
      rw [Nat.pow_succ] at h
      exact Nat.div_lt_of_lt_mul (Nat.mul_comm (256 ^ k) 256 ▸ h)
    rw [ih (n / 256) hp]
    omega

/-- Exact 4-byte little-endian length prefix + payload matching Rust/C++/Python. -/
def encodeChunkLE (bytes : List Nat) : List Nat :=
  encodeLE 4 bytes.length ++ bytes

/-- Decode exact 4-byte LE chunk prefix + payload bytes. -/
def decodeChunkLE (stream : List Nat) : Option (List Nat × List Nat) :=
  if stream.length < 4 then none
  else
    let len := decodeLE (stream.take 4)
    let rest := stream.drop 4
    if rest.length < len then none
    else some (rest.take len, rest.drop len)

theorem decodeChunkLE_encodeChunkLE (xs tail : List Nat) (hlen : xs.length < 2 ^ 32) :
    decodeChunkLE (encodeChunkLE xs ++ tail) = some (xs, tail) := by
  unfold encodeChunkLE decodeChunkLE
  have hel : (encodeLE 4 xs.length).length = 4 := encodeLE_length 4 xs.length
  have hbound : xs.length < 256 ^ 4 := by
    have : (2 : Nat) ^ 32 = 256 ^ 4 := by decide
    omega
  have hnotlt : ¬ (encodeLE 4 xs.length ++ (xs ++ tail)).length < 4 := by
    simp only [List.length_append, hel]
    omega
  have htake : (encodeLE 4 xs.length ++ (xs ++ tail)).take 4 = encodeLE 4 xs.length := by
    rw [← hel]
    exact List.take_left
  have hdrop : (encodeLE 4 xs.length ++ (xs ++ tail)).drop 4 = xs ++ tail := by
    rw [← hel]
    exact List.drop_left
  simp only [List.append_assoc, hnotlt, ↓reduceIte, htake, hdrop,
    decodeLE_encodeLE 4 xs.length hbound]
  have hrest : ¬ (xs ++ tail).length < xs.length := by
    simp only [List.length_append]
    omega
  simp

/-- Exact little-endian wire serializer matching `WithdrawalIntent::canonical_bytes()`. -/
def encodeIntentLE (w : QShield.DomainSeparation.WithdrawalIntent) : List Nat :=
  encodeChunkLE w.domainTag ++
  encodeLE 8 w.chainId ++
  encodeChunkLE w.vaultId ++
  encodeLE 8 w.seqNonce ++
  encodeLE 8 w.otsIndex ++
  encodeChunkLE w.railId ++
  encodeChunkLE w.recipient ++
  encodeLE 8 w.amountSat

/-- Canonical decoder inverting `encodeIntentLE`. -/
def decodeIntentLE (stream : List Nat) : Option QShield.DomainSeparation.WithdrawalIntent :=
  match decodeChunkLE stream with
  | none => none
  | some (domainTag, r1) =>
    if r1.length < 8 then none
    else
      let chainId := decodeLE (r1.take 8)
      match decodeChunkLE (r1.drop 8) with
      | none => none
      | some (vaultId, r2) =>
        if r2.length < 16 then none
        else
          let seqNonce := decodeLE (r2.take 8)
          let otsIndex := decodeLE ((r2.drop 8).take 8)
          match decodeChunkLE (r2.drop 16) with
          | none => none
          | some (railId, r3) =>
            match decodeChunkLE r3 with
            | none => none
            | some (recipient, r4) =>
              if r4.length ≠ 8 then none
              else
                some {
                  domainTag := domainTag
                  chainId := chainId
                  vaultId := vaultId
                  seqNonce := seqNonce
                  otsIndex := otsIndex
                  railId := railId
                  recipient := recipient
                  amountSat := decodeLE r4
                }

private theorem take8 (s : List Nat) (t : List Nat) (hs : s.length = 8) :
    (s ++ t).take 8 = s ∧ (s ++ t).drop 8 = t := by
  rw [← hs]
  exact ⟨List.take_left, List.drop_left⟩

theorem decodeIntentLE_encodeIntentLE (w : QShield.DomainSeparation.WithdrawalIntent)
    (hd : w.domainTag.length < 2 ^ 32)
    (hv : w.vaultId.length < 2 ^ 32)
    (hr : w.railId.length < 2 ^ 32)
    (hrec : w.recipient.length < 2 ^ 32)
    (hc : w.chainId < 2 ^ 64)
    (hs : w.seqNonce < 2 ^ 64)
    (ho : w.otsIndex < 2 ^ 64)
    (ha : w.amountSat < 2 ^ 64) :
    decodeIntentLE (encodeIntentLE w) = some w := by
  have p64 : (2 : Nat) ^ 64 = 256 ^ 8 := by decide
  unfold encodeIntentLE decodeIntentLE
  simp only [List.append_assoc]
  rw [decodeChunkLE_encodeChunkLE w.domainTag _ hd]
  dsimp only
  have hc_b : w.chainId < 256 ^ 8 := p64 ▸ hc
  have hs_b : w.seqNonce < 256 ^ 8 := p64 ▸ hs
  have ho_b : w.otsIndex < 256 ^ 8 := p64 ▸ ho
  have ha_b : w.amountSat < 256 ^ 8 := p64 ▸ ha
  have h1 : (encodeLE 8 w.chainId).length = 8 := encodeLE_length 8 w.chainId
  have h2 : (encodeLE 8 w.seqNonce).length = 8 := encodeLE_length 8 w.seqNonce
  have h3 : (encodeLE 8 w.otsIndex).length = 8 := encodeLE_length 8 w.otsIndex
  have h4 : (encodeLE 8 w.amountSat).length = 8 := encodeLE_length 8 w.amountSat
  have hl1 : ¬ (encodeLE 8 w.chainId ++ (encodeChunkLE w.vaultId ++
      (encodeLE 8 w.seqNonce ++ (encodeLE 8 w.otsIndex ++ (encodeChunkLE w.railId ++
      (encodeChunkLE w.recipient ++ encodeLE 8 w.amountSat)))))).length < 8 := by
    simp only [List.length_append, h1]; omega
  simp only [hl1, ↓reduceIte, (take8 _ _ h1).1, (take8 _ _ h1).2,
    decodeLE_encodeLE 8 w.chainId hc_b]
  rw [decodeChunkLE_encodeChunkLE w.vaultId _ hv]
  dsimp only
  have hl2 : ¬ (encodeLE 8 w.seqNonce ++ (encodeLE 8 w.otsIndex ++
      (encodeChunkLE w.railId ++ (encodeChunkLE w.recipient ++ encodeLE 8 w.amountSat)))).length < 16 := by
    simp only [List.length_append, h2, h3]; omega
  have hdrop16 : (encodeLE 8 w.seqNonce ++ (encodeLE 8 w.otsIndex ++
      (encodeChunkLE w.railId ++ (encodeChunkLE w.recipient ++ encodeLE 8 w.amountSat)))).drop 16 =
      encodeChunkLE w.railId ++ (encodeChunkLE w.recipient ++ encodeLE 8 w.amountSat) := by
    have hsplit : (encodeLE 8 w.seqNonce ++ encodeLE 8 w.otsIndex).length = 16 := by
      simp [h2, h3]
    rw [← List.append_assoc, ← hsplit]
    exact List.drop_left
  simp only [hl2, ↓reduceIte, (take8 _ _ h2).1, (take8 _ _ h2).2,
    (take8 _ _ h3).1, hdrop16, decodeLE_encodeLE 8 w.seqNonce hs_b,
    decodeLE_encodeLE 8 w.otsIndex ho_b]
  rw [decodeChunkLE_encodeChunkLE w.railId _ hr]
  dsimp only
  rw [decodeChunkLE_encodeChunkLE w.recipient _ hrec]
  dsimp only
  simp [h4, decodeLE_encodeLE 8 w.amountSat ha_b]

/-- Machine-checked wire-encoding injectivity matching Rust `WithdrawalIntent::canonical_bytes`! -/
theorem encodeIntentLE_injective
    {w₁ w₂ : QShield.DomainSeparation.WithdrawalIntent}
    (hd₁ : w₁.domainTag.length < 2 ^ 32) (hv₁ : w₁.vaultId.length < 2 ^ 32)
    (hr₁ : w₁.railId.length < 2 ^ 32) (hrec₁ : w₁.recipient.length < 2 ^ 32)
    (hc₁ : w₁.chainId < 2 ^ 64) (hs₁ : w₁.seqNonce < 2 ^ 64)
    (ho₁ : w₁.otsIndex < 2 ^ 64) (ha₁ : w₁.amountSat < 2 ^ 64)
    (hd₂ : w₂.domainTag.length < 2 ^ 32) (hv₂ : w₂.vaultId.length < 2 ^ 32)
    (hr₂ : w₂.railId.length < 2 ^ 32) (hrec₂ : w₂.recipient.length < 2 ^ 32)
    (hc₂ : w₂.chainId < 2 ^ 64) (hs₂ : w₂.seqNonce < 2 ^ 64)
    (ho₂ : w₂.otsIndex < 2 ^ 64) (ha₂ : w₂.amountSat < 2 ^ 64)
    (h : encodeIntentLE w₁ = encodeIntentLE w₂) : w₁ = w₂ := by
  have hdec := congrArg decodeIntentLE h
  rw [decodeIntentLE_encodeIntentLE w₁ hd₁ hv₁ hr₁ hrec₁ hc₁ hs₁ ho₁ ha₁,
      decodeIntentLE_encodeIntentLE w₂ hd₂ hv₂ hr₂ hrec₂ hc₂ hs₂ ho₂ ha₂] at hdec
  exact Option.some.inj hdec

def bytesToHex (bs : List Nat) : String :=
  let hexDigit (n : Nat) : Char :=
    if n < 10 then Char.ofNat ('0'.toNat + n) else Char.ofNat ('a'.toNat + n - 10)
  String.ofList (bs.flatMap fun b => [hexDigit ((b % 256) / 16), hexDigit (b % 16)])

def strBytes (s : String) : List Nat :=
  s.toUTF8.toList.map UInt8.toNat

/-- Reference conformance intent matching `cpp/qshield_diff.cpp` self-test vector. -/
def referenceConformanceIntent : QShield.DomainSeparation.WithdrawalIntent := {
  domainTag := strBytes "FURLPAY-QSHIELD-AUTH-V1"
  chainId := 0
  vaultId := strBytes "vault-alpha"
  seqNonce := 1
  otsIndex := 0
  railId := strBytes "btc-p2mr"
  recipient := strBytes "bc1ztest"
  amountSat := 100000
}

def referenceConformanceHex : String :=
  bytesToHex (encodeIntentLE referenceConformanceIntent)

def conformanceVector1 : QShield.DomainSeparation.WithdrawalIntent := {
  domainTag := strBytes "FURLPAY-QSHIELD-AUTH-V1"
  chainId := 0
  vaultId := []
  seqNonce := 0
  otsIndex := 0
  railId := []
  recipient := []
  amountSat := 0
}

def conformanceVector2 : QShield.DomainSeparation.WithdrawalIntent := {
  domainTag := strBytes "FURLPAY-QSHIELD-AUTH-V1"
  chainId := 18446744073709551615
  vaultId := strBytes "vault-max"
  seqNonce := 18446744073709551615
  otsIndex := 18446744073709551615
  railId := strBytes "eth-erc4337"
  recipient := strBytes "0xdeadbeef"
  amountSat := 18446744073709551615
}

def conformanceVector3 : QShield.DomainSeparation.WithdrawalIntent := {
  domainTag := strBytes "FURLPAY-QSHIELD-AUTH-V1"
  chainId := 1
  vaultId := strBytes "vault-a"
  seqNonce := 42
  otsIndex := 7
  railId := strBytes "btc-p2m"
  recipient := strBytes "rbc1ztest"
  amountSat := 100000
}

def conformanceVector1Hex : String := bytesToHex (encodeIntentLE conformanceVector1)
def conformanceVector2Hex : String := bytesToHex (encodeIntentLE conformanceVector2)
def conformanceVector3Hex : String := bytesToHex (encodeIntentLE conformanceVector3)

end QShield.Conformance
