/-
  QShield.HybridCombiner
  Formalizes FurlPay Q-SHIELD's AND-Combiner Composite Signature architecture
  (e.g., ECDSA secp256k1 + FIPS 204 ML-DSA-65 or ML-DSA-65 + Stateful SHA-256 XMSS/OTS).
  Proves that compromising the composite authorization requires breaking BOTH schemes.
-/

namespace QShield.HybridCombiner

/-- Abstract signature scheme parameterized over public key, message, and signature types. -/
structure SigScheme (PK Msg Sig : Type) where
  verify : PK → Msg → Sig → Bool

/-- Composite AND-combiner pairing two independent signature schemes. -/
def compositeScheme {PK₁ Msg Sig₁ PK₂ Sig₂ : Type}
    (S₁ : SigScheme PK₁ Msg Sig₁) (S₂ : SigScheme PK₂ Msg Sig₂) :
    SigScheme (PK₁ × PK₂) Msg (Sig₁ × Sig₂) where
  verify := fun (pk₁, pk₂) msg (σ₁, σ₂) => S₁.verify pk₁ msg σ₁ && S₂.verify pk₂ msg σ₂

/-- Fresh-message forgery predicate relative to an already-queried message log `signed`. -/
def isForgery {PK Msg Sig : Type} (S : SigScheme PK Msg Sig)
    (pk : PK) (signed : Msg → Prop) (m : Msg) (σ : Sig) : Prop :=
  S.verify pk m σ = true ∧ ¬ signed m

/-- Combiner Reduction Theorem: Any valid fresh-message forgery against the composite verifier
    simultaneously projects into valid fresh-message forgeries for BOTH component schemes. -/
theorem composite_forgery_implies_both {PK₁ Msg Sig₁ PK₂ Sig₂ : Type}
    (S₁ : SigScheme PK₁ Msg Sig₁) (S₂ : SigScheme PK₂ Msg Sig₂)
    (pk₁ : PK₁) (pk₂ : PK₂) (signed : Msg → Prop)
    (m : Msg) (σ₁ : Sig₁) (σ₂ : Sig₂)
    (h : isForgery (compositeScheme S₁ S₂) (pk₁, pk₂) signed m (σ₁, σ₂)) :
    isForgery S₁ pk₁ signed m σ₁ ∧ isForgery S₂ pk₂ signed m σ₂ := by
  rcases h with ⟨hver, hfresh⟩
  simp only [compositeScheme, Bool.and_eq_true] at hver
  exact ⟨⟨hver.1, hfresh⟩, ⟨hver.2, hfresh⟩⟩

theorem filter_length_le_of_imp {α : Type _} (xs : List α) (p q : α → Bool)
    (himp : ∀ x, p x = true → q x = true) :
    (xs.filter p).length ≤ (xs.filter q).length := by
  induction xs with
  | nil => simp
  | cons a as ih =>
    simp only [List.filter_cons]
    cases hp : p a
    · cases hq : q a
      · exact ih
      · simp; exact Nat.le_trans ih (Nat.le_succ _)
    · have hq : q a = true := himp a hp
      simp [hq]
      exact ih

/-- Finite-space counting form: Over any finite query/attempt space `Ω`, the count of winning
    forgeries of the AND-combiner cannot exceed the minimum of either scheme's winning count.
    Therefore `Adv_composite ≤ min(Adv_classical, Adv_PQC)`. -/
theorem finite_win_count_le_min (Ω : List α)
    (win₁ win₂ : α → Bool) :
    (Ω.filter (fun x => win₁ x && win₂ x)).length ≤
      min (Ω.filter win₁).length (Ω.filter win₂).length := by
  apply Nat.le_min.mpr
  constructor
  · apply filter_length_le_of_imp
    intro x hx
    simp only [Bool.and_eq_true] at hx
    exact hx.1
  · apply filter_length_le_of_imp
    intro x hx
    simp only [Bool.and_eq_true] at hx
    exact hx.2

end QShield.HybridCombiner
