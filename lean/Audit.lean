import QShield

#print axioms QShield.DomainSeparation.decode_encodeIntent
#print axioms QShield.DomainSeparation.encodeIntent_injective
#print axioms QShield.HybridCombiner.composite_forgery_implies_both
#print axioms QShield.HybridCombiner.finite_win_count_le_min
#print axioms QShield.ReplayMonotonicity.applyTx_preserves_valid
#print axioms QShield.ReplayMonotonicity.applyTx_strict_monotonicity
#print axioms QShield.ReplayMonotonicity.tx_cannot_replay_immediately
#print axioms QShield.ReplayMonotonicity.sequential_ots_leaves_distinct
#print axioms QShield.ScriptStack.clampedIdx_bounded
#print axioms QShield.ScriptStack.opRoll_preserves_length
#print axioms QShield.ScriptStack.pick_past_comms_not_commit20
#print axioms QShield.ScriptStack.roll_past_comms_not_commit20
#print axioms QShield.ScriptStack.hashChain_no_backward_opening
#print axioms QShield.Conformance.decodeLE_encodeLE
#print axioms QShield.Conformance.decodeChunkLE_encodeChunkLE
#print axioms QShield.Conformance.decodeIntentLE_encodeIntentLE
#print axioms QShield.Conformance.encodeIntentLE_injective
#eval IO.println s!"CONFORMANCE_VECTOR_0_HEX={QShield.Conformance.referenceConformanceHex}"
