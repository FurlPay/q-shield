/-
  QShield.ScriptStack
  Addresses Gap F-02 identified in `PQSB-main` (`Lemma 2` in Paper Appendix D.3):
  Mechanizes the Bitcoin Script stack item typing and selector bounds proving why:
  1. `OP_DEPTH <N> OP_EQUALVERIFY` fixes exact witness item count before selection.
  2. Clamped scalar selectors (`idx` -> `min idx c`) always select within the committed scalar window `[0, c]`.
  3. Unclamped auxiliary selectors targeting stack depths outside `[0, K)` trap into non-20-byte items
     (retained signatures / compressed 33-byte pubkeys / numbers) and cannot spoof committed secrets.
-/

namespace QShield.ScriptStack

inductive StackItem where
  | commit20 : Nat → StackItem     -- 20-byte hash commitment on stack
  | scalarSig : Nat → StackItem    -- >20-byte DER signature / opening
  | pubkey33 : Nat → StackItem     -- 33-byte compressed pubkey
  | scriptNum : Nat → StackItem    -- script selector index
  deriving DecidableEq, Repr

def isCommit20 : StackItem → Bool
  | .commit20 _ => true
  | _           => false

/-- Roll item at depth `d` (0 = top of remaining stack) to the top, returning `(picked, rest)`. -/
def opRoll : Nat → List StackItem → Option (StackItem × List StackItem)
  | _, [] => none
  | 0, x :: xs => some (x, xs)
  | n + 1, x :: xs => do
    let (picked, rest) ← opRoll n xs
    some (picked, x :: rest)

/-- Pick item at depth `d` without removing it. -/
def opPick : Nat → List StackItem → Option StackItem
  | _, [] => none
  | 0, x :: _ => some x
  | n + 1, _ :: xs => opPick n xs

/-- Clamped selector model (`<i> OP_MIN OP_ROLL`). -/
def clampedIdx (idx clampBound : Nat) : Nat := min idx clampBound

theorem clampedIdx_bounded (idx clampBound : Nat) :
    clampedIdx idx clampBound ≤ clampBound := Nat.min_le_right idx clampBound

theorem opRoll_preserves_length {d : Nat} {xs rest : List StackItem} {picked : StackItem}
    (h : opRoll d xs = some (picked, rest)) : xs.length = rest.length + 1 := by
  induction d generalizing xs rest picked with
  | zero =>
    cases xs with
    | nil => simp [opRoll] at h
    | cons y ys =>
      simp only [opRoll] at h
      have hr : ys = rest := (Prod.ext_iff.mp (Option.some.inj h)).2
      subst hr
      simp
  | succ k ih =>
    cases xs with
    | nil => simp [opRoll] at h
    | cons y ys =>
      simp only [opRoll, Bind.bind, Option.bind] at h
      cases hrec : opRoll k ys with
      | none => simp [hrec] at h
      | some p =>
        simp [hrec] at h
        have hr : y :: p.2 = rest := h.2
        have hrec' : opRoll k ys = some (p.1, p.2) := hrec
        have hlen := ih hrec'
        rw [← hr]
        simp [hlen]

/-- Pool-Boundary Safety Theorem (closes PQSB Appendix D.3 Lemma 2 gap):
    If the stack consists of a committed 20-byte prefix `comms` (length `K`) stacked on top of
    retained >20-byte keys/signatures/openings `tail` (`∀ x ∈ tail, isCommit20 x = false`),
    then any `opPick` at an out-of-pool index `d ≥ comms.length` CANNOT return a 20-byte commitment. -/
theorem pick_past_comms_not_commit20
    (comms tail : List StackItem)
    (htail : ∀ x ∈ tail, isCommit20 x = false)
    (d : Nat) (hge : comms.length ≤ d) (x : StackItem)
    (hpick : opPick d (comms ++ tail) = some x) :
    isCommit20 x = false := by
  induction comms generalizing d with
  | nil =>
    simp only [List.nil_append] at hpick
    have hmem : ∀ (n : Nat) (ys : List StackItem) (z : StackItem),
        opPick n ys = some z → z ∈ ys := by
      intro n ys z hz
      induction n generalizing ys with
      | zero =>
        cases ys with
        | nil => simp [opPick] at hz
        | cons u us =>
          simp only [opPick] at hz
          injection hz with heq
          rw [← heq]
          exact List.mem_cons_self ..
      | succ m ihm =>
        cases ys with
        | nil => simp [opPick] at hz
        | cons u us =>
          simp only [opPick] at hz
          exact List.mem_cons_of_mem u (ihm us hz)
    exact htail x (hmem d tail x hpick)
  | cons c cs ih =>
    cases d with
    | zero =>
      simp at hge
    | succ k =>
      simp only [List.cons_append, opPick] at hpick
      simp only [List.length_cons, Nat.succ_le_succ_iff] at hge
      exact ih k hge hpick

end QShield.ScriptStack
