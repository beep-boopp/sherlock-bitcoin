package analysis

import (
	"sherlock/internal/parser"
	"sherlock/internal/script"
)

// =============================================================================
// Internal helpers
// =============================================================================

// isRoundValue returns true when v is a positive multiple of 10,000 satoshis.
// Round amounts are a proxy for intentionally chosen payment values.
func isRoundValue(v uint64) bool {
	return v > 0 && v%10000 == 0
}

// spendableOutputs filters out OP_RETURN outputs, which are unspendable and
// must not count toward fan-out or consolidation metrics.
func spendableOutputs(outputs []parser.TxOutput) []parser.TxOutput {
	result := make([]parser.TxOutput, 0, len(outputs))
	for _, out := range outputs {
		if script.ClassifyOutputScript(out.ScriptPubKey) != "op_return" {
			result = append(result, out)
		}
	}
	return result
}

// scriptTypeCounts returns a frequency map of output script types.
func scriptTypeCounts(outputs []parser.TxOutput) map[string]int {
	counts := make(map[string]int)
	for _, out := range outputs {
		t := script.ClassifyOutputScript(out.ScriptPubKey)
		counts[t]++
	}
	return counts
}

// dominantScriptType returns the most common script type among outputs and its count.
// Ties are broken arbitrarily by map iteration order.
func dominantScriptType(outputs []parser.TxOutput) (string, int) {
	counts := scriptTypeCounts(outputs)
	var bestType string
	var bestCount int
	for t, c := range counts {
		if c > bestCount {
			bestCount = c
			bestType = t
		}
	}
	return bestType, bestCount
}

// largestOutputShare returns the fraction of total output value held by the
// single largest output. Returns 0 when total output value is zero.
func largestOutputShare(outputs []parser.TxOutput) float64 {
	var total, maxVal uint64
	for _, out := range outputs {
		total += out.Value
		if out.Value > maxVal {
			maxVal = out.Value
		}
	}
	if total == 0 {
		return 0
	}
	return float64(maxVal) / float64(total)
}

// hasMeaningfulValueAsymmetry returns true when, among exactly 2 outputs,
// the larger carries at least twice the value of the smaller.
// This filters out near-equal splits that are unlikely to be payment+change.
func hasMeaningfulValueAsymmetry(outputs []parser.TxOutput) bool {
	if len(outputs) != 2 {
		return false
	}
	a, b := outputs[0].Value, outputs[1].Value
	if a == 0 || b == 0 {
		return false
	}
	if a > b {
		return a >= 2*b
	}
	return b >= 2*a
}

// majorityScriptType returns true when more than half of the given outputs
// share the same script type. A strict majority (>50%) is required.
func majorityScriptType(outputs []parser.TxOutput) bool {
	counts := scriptTypeCounts(outputs)
	threshold := len(outputs) / 2
	for _, c := range counts {
		if c > threshold {
			return true
		}
	}
	return false
}

// =============================================================================
// Detector functions
// =============================================================================

// DetectCIOH implements the Common Input Ownership Heuristic.
// If a transaction has more than one input, chain analysis assumes all inputs
// are controlled by the same wallet. Co-spending implies co-ownership.
// This heuristic is intentionally broad; coinbase exclusion is handled at
// classification time, not here.
func DetectCIOH(tx *parser.Transaction) bool {
	return len(tx.Inputs) > 1
}

// DetectOpReturn returns true if any output uses an OP_RETURN script.
// OP_RETURN outputs are unspendable and used for data embedding or burns.
// Transactions with such outputs are protocol anchors or token ops, not payments.
func DetectOpReturn(tx *parser.Transaction) bool {
	for _, out := range tx.Outputs {
		if script.ClassifyOutputScript(out.ScriptPubKey) == "op_return" {
			return true
		}
	}
	return false
}

// DetectBatchPayment detects a single entity paying many recipients at once.
// OP_RETURN outputs are excluded from the fan-out count because they do not
// represent spendable recipient addresses. A strict majority of spendable
// outputs must share the same script type to confirm a consistent payment pattern.
//
// Criteria:
//   - at most 2 inputs (single payer with few UTXOs)
//   - at least 4 spendable outputs (many recipients, OP_RETURN excluded)
//   - strict majority of spendable outputs share the same script type
func DetectBatchPayment(tx *parser.Transaction) bool {
	if len(tx.Inputs) > 2 {
		return false
	}
	spendable := spendableOutputs(tx.Outputs)
	if len(spendable) < 4 {
		return false
	}
	return majorityScriptType(spendable)
}

// DetectConsolidation detects a many-inputs-to-few-outputs UTXO sweep.
// This represents a wallet collapsing fragmented UTXOs to reduce future fees.
// OP_RETURN outputs disqualify the transaction: a consolidation sweep has no
// data payload, and their presence suggests a different transaction purpose.
//
// Criteria:
//   - at least 5 inputs (many UTXOs consumed)
//   - at most 2 outputs (consolidated target; OP_RETURN disqualifies)
//   - largest output holds >= 70% of total output value
func DetectConsolidation(tx *parser.Transaction) bool {
	if len(tx.Inputs) < 5 || len(tx.Outputs) > 2 {
		return false
	}
	if DetectOpReturn(tx) {
		return false
	}
	return largestOutputShare(tx.Outputs) >= 0.70
}

// AnalyzeChangeDetection detects a change output using a combined round-number
// and script-type heuristic, and returns structured metadata when detected.
//
// A payment typically has a round sender-chosen amount; the change is the exact
// uneven remainder. The non-round output is identified as the likely change.
//
//  1. Exactly one of the two outputs is a positive round multiple of 10,000 sats.
//
//  2a. The outputs have different script types → method "script_type_match+round_value",
//      confidence "high" (strong: recipients and senders often use different wallet gens).
//  2b. Same script type but larger ≥ 2× smaller → method "value_asymmetry+round_value",
//      confidence "medium" (weaker: same-type wallets, asymmetry is the only signal).
//
// Criteria:
//   - exactly 2 outputs
//   - exactly one round value (10,000-sat multiple)
//   - different script types OR meaningful value asymmetry (≥ 2:1 ratio)
func AnalyzeChangeDetection(tx *parser.Transaction) ChangeDetectionResult {
	if len(tx.Outputs) != 2 {
		return ChangeDetectionResult{Detected: false}
	}
	out0, out1 := tx.Outputs[0], tx.Outputs[1]
	v0Round := isRoundValue(out0.Value)
	v1Round := isRoundValue(out1.Value)

	// Require exactly one round value.
	if v0Round == v1Round {
		return ChangeDetectionResult{Detected: false}
	}

	// The non-round output is the change (uneven remainder returned to sender).
	changeIdx := 0
	if v0Round {
		changeIdx = 1
	}

	type0 := script.ClassifyOutputScript(out0.ScriptPubKey)
	type1 := script.ClassifyOutputScript(out1.ScriptPubKey)

	if type0 != type1 {
		return ChangeDetectionResult{
			Detected:          true,
			LikelyChangeIndex: &changeIdx,
			Method:            "script_type_match+round_value",
			Confidence:        "high",
		}
	}

	if hasMeaningfulValueAsymmetry(tx.Outputs) {
		return ChangeDetectionResult{
			Detected:          true,
			LikelyChangeIndex: &changeIdx,
			Method:            "value_asymmetry+round_value",
			Confidence:        "medium",
		}
	}

	return ChangeDetectionResult{Detected: false}
}

// DetectChange is a thin boolean wrapper around AnalyzeChangeDetection.
// Used by DetectSelfTransfer and other callers that only need the detected flag.
func DetectChange(tx *parser.Transaction) bool {
	return AnalyzeChangeDetection(tx).Detected
}

// DetectSelfTransfer identifies "wallet-internal" transfers where funds appear
// to move between addresses controlled by the same wallet. It is conservative
// and returns false whenever a stronger heuristic already accounts for the tx.
//
// Criteria (all must hold):
//   - not OP_RETURN, not consolidation, not batch_payment
//   - 1 or 2 spendable outputs (OP_RETURN outputs excluded)
//   - all spendable outputs share a single known (non-"unknown") script type
//   - change detection is false (no payment+change pattern)
//   - if 2 outputs: neither is a round value AND no meaningful value asymmetry
//
// Intent: captures same-type, same-wallet sweeps without stealing transactions
// that already exhibit payment, batch, consolidation, or data-embed signals.
func DetectSelfTransfer(tx *parser.Transaction) bool {
	// Delegate to existing detectors so self_transfer never co-fires with them.
	if DetectOpReturn(tx) {
		return false
	}
	if DetectConsolidation(tx) {
		return false
	}
	if DetectBatchPayment(tx) {
		return false
	}

	spendable := spendableOutputs(tx.Outputs)
	if len(spendable) == 0 || len(spendable) > 2 {
		return false
	}

	// All spendable outputs must share a single known script type.
	// If the dominant type covers fewer than all outputs, types are mixed.
	domType, domCount := dominantScriptType(spendable)
	if domType == "unknown" || domCount != len(spendable) {
		return false
	}

	// A payment+change pattern already provides a more specific interpretation.
	if DetectChange(tx) {
		return false
	}

	if len(spendable) == 1 {
		// Single output, same known type — classic sweep-to-self pattern.
		return true
	}

	// Two spendable outputs: reject if either carries a round value (payment
	// signal) or if the values are meaningfully asymmetric (2:1 or more).
	if isRoundValue(spendable[0].Value) || isRoundValue(spendable[1].Value) {
		return false
	}
	if hasMeaningfulValueAsymmetry(spendable) {
		return false
	}
	return true
}

// =============================================================================
// Coordinator
// =============================================================================

// AnalyzeTransaction runs all six heuristics against a single transaction and
// returns the populated TxHeuristics struct. undoCoins is accepted for interface
// compatibility but is not used by the current heuristic set.
func AnalyzeTransaction(tx *parser.Transaction, undoCoins []parser.UndoCoin) TxHeuristics {
	return TxHeuristics{
		CIOH:            HeuristicResult{Detected: DetectCIOH(tx)},
		ChangeDetection: AnalyzeChangeDetection(tx),
		Consolidation:   HeuristicResult{Detected: DetectConsolidation(tx)},
		BatchPayment:    HeuristicResult{Detected: DetectBatchPayment(tx)},
		OpReturn:        HeuristicResult{Detected: DetectOpReturn(tx)},
		SelfTransfer:    HeuristicResult{Detected: DetectSelfTransfer(tx)},
	}
}
