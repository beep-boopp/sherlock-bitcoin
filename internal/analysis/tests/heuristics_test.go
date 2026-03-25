package tests

import (
	"testing"

	"sherlock/internal/analysis"
	"sherlock/internal/parser"
)

// =============================================================================
// Script and transaction helpers
// =============================================================================

// p2pkhScript returns a valid 25-byte P2PKH scriptPubKey (all-zero key hash).
func p2pkhScript() []byte {
	s := make([]byte, 25)
	s[0] = 0x76; s[1] = 0xa9; s[2] = 0x14
	s[23] = 0x88; s[24] = 0xac
	return s
}

// p2wpkhScript returns a valid 22-byte P2WPKH scriptPubKey (all-zero key hash).
func p2wpkhScript() []byte {
	s := make([]byte, 22)
	s[0] = 0x00; s[1] = 0x14
	return s
}

// p2shScript returns a valid 23-byte P2SH scriptPubKey (all-zero script hash).
func p2shScript() []byte {
	s := make([]byte, 23)
	s[0] = 0xa9; s[1] = 0x14
	s[22] = 0x87
	return s
}

// p2trScript returns a valid 34-byte P2TR scriptPubKey (all-zero x-only key).
func p2trScript() []byte {
	s := make([]byte, 34)
	s[0] = 0x51; s[1] = 0x20
	return s
}

// opReturnScript returns a minimal 2-byte OP_RETURN scriptPubKey.
func opReturnScript() []byte {
	return []byte{0x6a, 0x00}
}

// coinbaseTxid returns a 64-char all-zero hex string (coinbase prevout txid).
func coinbaseTxid() string {
	var b [64]byte
	for i := range b {
		b[i] = '0'
	}
	return string(b[:])
}

// inputs returns a slice of n minimal non-coinbase TxInputs.
func inputs(n int) []parser.TxInput {
	s := make([]parser.TxInput, n)
	for i := range s {
		s[i] = parser.TxInput{Txid: "aabbccdd", Vout: 0}
	}
	return s
}

// p2pkhOutputs returns n outputs each with the given value and a P2PKH script.
func p2pkhOutputs(n int, value uint64) []parser.TxOutput {
	s := make([]parser.TxOutput, n)
	for i := range s {
		s[i] = parser.TxOutput{Value: value, ScriptPubKey: p2pkhScript()}
	}
	return s
}

// =============================================================================
// CIOH
// =============================================================================

func TestCIOHMultipleInputs(t *testing.T) {
	tx := &parser.Transaction{Inputs: inputs(2)}
	if !analysis.DetectCIOH(tx) {
		t.Error("expected CIOH detected for 2 inputs")
	}
}

func TestCIOHSingleInput(t *testing.T) {
	tx := &parser.Transaction{Inputs: inputs(1)}
	if analysis.DetectCIOH(tx) {
		t.Error("expected CIOH not detected for 1 input")
	}
}

// TestCIOHCoinbaseNotExcluded documents that CIOH itself does not filter coinbase;
// that responsibility belongs to the classifier. A coinbase tx has 1 input so
// CIOH is false here as a natural consequence, not due to explicit exclusion.
func TestCIOHCoinbaseNotExcluded(t *testing.T) {
	tx := &parser.Transaction{
		Inputs: []parser.TxInput{
			{Txid: coinbaseTxid(), Vout: 0xffffffff},
		},
	}
	if analysis.DetectCIOH(tx) {
		t.Error("coinbase has 1 input: CIOH must not fire")
	}
}

// =============================================================================
// Change Detection
// =============================================================================

func TestChangeDetection(t *testing.T) {
	idx := func(i int) *int { return &i }

	type tc struct {
		name           string
		outputs        []parser.TxOutput
		wantDetected   bool
		wantIndex      *int
		wantMethod     string
		wantConfidence string
	}
	cases := []tc{
		{
			// Primary signal: one round value + different script types (P2PKH → P2WPKH).
			// out0 is round (payment), out1 is non-round (change) → change index 1.
			name: "different script types, one round value — change at index 1",
			outputs: []parser.TxOutput{
				{Value: 100000, ScriptPubKey: p2pkhScript()},  // round — payment
				{Value: 73412, ScriptPubKey: p2wpkhScript()},  // not round — change
			},
			wantDetected:   true,
			wantIndex:      idx(1),
			wantMethod:     "script_type_match+round_value",
			wantConfidence: "high",
		},
		{
			// Same path but outputs swapped: out0 non-round (change), out1 round (payment).
			// Verifies index is not hardcoded to 1.
			name: "different script types, change at index 0",
			outputs: []parser.TxOutput{
				{Value: 73412, ScriptPubKey: p2wpkhScript()},  // not round — change
				{Value: 100000, ScriptPubKey: p2pkhScript()},  // round — payment
			},
			wantDetected:   true,
			wantIndex:      idx(0),
			wantMethod:     "script_type_match+round_value",
			wantConfidence: "high",
		},
		{
			// Same script type + one round + ratio >= 2:1 → fires via asymmetry branch.
			name: "same script type, meaningful asymmetry (2:1 or more)",
			outputs: []parser.TxOutput{
				{Value: 200000, ScriptPubKey: p2pkhScript()}, // round, 2× the other
				{Value: 99873, ScriptPubKey: p2pkhScript()},  // not round — change
			},
			wantDetected:   true,
			wantIndex:      idx(1),
			wantMethod:     "value_asymmetry+round_value",
			wantConfidence: "medium",
		},
		{
			// Same script type + one round BUT ratio < 2:1 → too weak to call change.
			name: "same script type, similar values (ratio < 2:1)",
			outputs: []parser.TxOutput{
				{Value: 100000, ScriptPubKey: p2pkhScript()},
				{Value: 99873, ScriptPubKey: p2pkhScript()},
			},
			wantDetected:   false,
			wantIndex:      nil,
			wantMethod:     "",
			wantConfidence: "",
		},
		{
			// Both outputs are round — no asymmetric remainder present.
			name: "both outputs round",
			outputs: []parser.TxOutput{
				{Value: 100000, ScriptPubKey: p2pkhScript()},
				{Value: 200000, ScriptPubKey: p2pkhScript()},
			},
			wantDetected:   false,
			wantIndex:      nil,
			wantMethod:     "",
			wantConfidence: "",
		},
		{
			// Neither output is round — payment amount is ambiguous.
			name: "neither output round",
			outputs: []parser.TxOutput{
				{Value: 12345, ScriptPubKey: p2pkhScript()},
				{Value: 67891, ScriptPubKey: p2pkhScript()},
			},
			wantDetected:   false,
			wantIndex:      nil,
			wantMethod:     "",
			wantConfidence: "",
		},
		{
			// More than 2 outputs — heuristic only applies to 2-output txs.
			name: "more than 2 outputs",
			outputs: []parser.TxOutput{
				{Value: 100000, ScriptPubKey: p2pkhScript()},
				{Value: 73412, ScriptPubKey: p2wpkhScript()},
				{Value: 50000, ScriptPubKey: p2pkhScript()},
			},
			wantDetected:   false,
			wantIndex:      nil,
			wantMethod:     "",
			wantConfidence: "",
		},
		{
			// Different script types but BOTH round — no change remainder.
			name: "different script types, both round",
			outputs: []parser.TxOutput{
				{Value: 100000, ScriptPubKey: p2pkhScript()},
				{Value: 200000, ScriptPubKey: p2wpkhScript()},
			},
			wantDetected:   false,
			wantIndex:      nil,
			wantMethod:     "",
			wantConfidence: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := &parser.Transaction{Inputs: inputs(1), Outputs: tc.outputs}
			got := analysis.AnalyzeChangeDetection(tx)

			if got.Detected != tc.wantDetected {
				t.Errorf("Detected = %v, want %v", got.Detected, tc.wantDetected)
			}
			if tc.wantIndex == nil {
				if got.LikelyChangeIndex != nil {
					t.Errorf("LikelyChangeIndex = %d, want nil", *got.LikelyChangeIndex)
				}
			} else {
				if got.LikelyChangeIndex == nil {
					t.Errorf("LikelyChangeIndex = nil, want %d", *tc.wantIndex)
				} else if *got.LikelyChangeIndex != *tc.wantIndex {
					t.Errorf("LikelyChangeIndex = %d, want %d", *got.LikelyChangeIndex, *tc.wantIndex)
				}
			}
			if got.Method != tc.wantMethod {
				t.Errorf("Method = %q, want %q", got.Method, tc.wantMethod)
			}
			if got.Confidence != tc.wantConfidence {
				t.Errorf("Confidence = %q, want %q", got.Confidence, tc.wantConfidence)
			}
		})
	}
}

// =============================================================================
// Batch Payment
// =============================================================================

func TestBatchPayment(t *testing.T) {
	type tc struct {
		name    string
		ins     []parser.TxInput
		outs    []parser.TxOutput
		want    bool
	}
	cases := []tc{
		{
			name: "1 input, 4 homogeneous P2PKH outputs",
			ins:  inputs(1),
			outs: p2pkhOutputs(4, 10000),
			want: true,
		},
		{
			name: "2 inputs, 5 P2PKH outputs — at limit",
			ins:  inputs(2),
			outs: p2pkhOutputs(5, 10000),
			want: true,
		},
		{
			// 3 spendable P2PKH + 1 OP_RETURN — OP_RETURN excluded, only 3 spendable
			name: "3 spendable P2PKH + 1 OP_RETURN (< 4 spendable threshold)",
			ins:  inputs(1),
			outs: append(p2pkhOutputs(3, 10000), parser.TxOutput{
				Value: 0, ScriptPubKey: opReturnScript(),
			}),
			want: false,
		},
		{
			// 4 spendable P2PKH + 1 OP_RETURN — 4 spendable, P2PKH majority holds
			name: "4 spendable P2PKH + 1 OP_RETURN (OP_RETURN excluded, majority holds)",
			ins:  inputs(1),
			outs: append(p2pkhOutputs(4, 10000), parser.TxOutput{
				Value: 0, ScriptPubKey: opReturnScript(),
			}),
			want: true,
		},
		{
			// 4 outputs with 4 distinct spendable types — no majority
			name: "4 spendable outputs, all different script types",
			ins:  inputs(1),
			outs: []parser.TxOutput{
				{Value: 10000, ScriptPubKey: p2pkhScript()},
				{Value: 10000, ScriptPubKey: p2wpkhScript()},
				{Value: 10000, ScriptPubKey: p2shScript()},
				{Value: 10000, ScriptPubKey: p2trScript()},
			},
			want: false,
		},
		{
			name: "3 inputs — exceeds ≤2 input limit",
			ins:  inputs(3),
			outs: p2pkhOutputs(4, 10000),
			want: false,
		},
		{
			name: "1 input, only 3 spendable outputs",
			ins:  inputs(1),
			outs: p2pkhOutputs(3, 10000),
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := &parser.Transaction{Inputs: tc.ins, Outputs: tc.outs}
			got := analysis.DetectBatchPayment(tx)
			if got != tc.want {
				t.Errorf("DetectBatchPayment = %v, want %v", got, tc.want)
			}
		})
	}
}

// =============================================================================
// Consolidation
// =============================================================================

func TestConsolidation(t *testing.T) {
	type tc struct {
		name string
		ins  []parser.TxInput
		outs []parser.TxOutput
		want bool
	}
	cases := []tc{
		{
			// Classic sweep: many inputs → 1 dominant output (100%)
			name: "5 inputs, 1 output — fully dominant",
			ins:  inputs(5),
			outs: p2pkhOutputs(1, 1000000),
			want: true,
		},
		{
			// Two outputs where one carries 90% of value — above 70% threshold
			name: "6 inputs, 2 outputs — 90% dominant",
			ins:  inputs(6),
			outs: []parser.TxOutput{
				{Value: 900000, ScriptPubKey: p2pkhScript()},
				{Value: 100000, ScriptPubKey: p2pkhScript()},
			},
			want: true,
		},
		{
			// Two equal outputs — 50% each, below the 70% threshold
			name: "5 inputs, 2 equal outputs — 50/50 split",
			ins:  inputs(5),
			outs: []parser.TxOutput{
				{Value: 500000, ScriptPubKey: p2pkhScript()},
				{Value: 500000, ScriptPubKey: p2pkhScript()},
			},
			want: false,
		},
		{
			// OP_RETURN present — consolidation with a data payload is implausible
			name: "5 inputs, 1 output + OP_RETURN — disqualified by OP_RETURN",
			ins:  inputs(5),
			outs: []parser.TxOutput{
				{Value: 1000000, ScriptPubKey: p2pkhScript()},
				{Value: 0, ScriptPubKey: opReturnScript()},
			},
			want: false,
		},
		{
			// Only 4 inputs — below the ≥5 input threshold
			name: "4 inputs, 1 output — too few inputs",
			ins:  inputs(4),
			outs: p2pkhOutputs(1, 1000000),
			want: false,
		},
		{
			// 3 outputs — exceeds the ≤2 output ceiling
			name: "5 inputs, 3 outputs — too many outputs",
			ins:  inputs(5),
			outs: p2pkhOutputs(3, 333333),
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := &parser.Transaction{Inputs: tc.ins, Outputs: tc.outs}
			got := analysis.DetectConsolidation(tx)
			if got != tc.want {
				t.Errorf("DetectConsolidation = %v, want %v", got, tc.want)
			}
		})
	}
}

// =============================================================================
// OP_RETURN
// =============================================================================

func TestOpReturnDetected(t *testing.T) {
	tx := &parser.Transaction{
		Inputs:  inputs(1),
		Outputs: []parser.TxOutput{{Value: 0, ScriptPubKey: opReturnScript()}},
	}
	if !analysis.DetectOpReturn(tx) {
		t.Error("expected OP_RETURN detected")
	}
}

func TestOpReturnNotDetected(t *testing.T) {
	tx := &parser.Transaction{
		Inputs:  inputs(1),
		Outputs: p2pkhOutputs(2, 50000),
	}
	if analysis.DetectOpReturn(tx) {
		t.Error("expected no OP_RETURN")
	}
}

// unknownScript returns a 4-byte script that ClassifyOutputScript cannot match.
func unknownScript() []byte {
	return []byte{0xde, 0xad, 0xbe, 0xef}
}

// =============================================================================
// Self Transfer
// =============================================================================

func TestSelfTransfer(t *testing.T) {
	type tc struct {
		name string
		tx   *parser.Transaction
		want bool
	}
	cases := []tc{
		{
			// Classic sweep: 1 input → 1 P2PKH output, same known type.
			name: "1 input, 1 P2PKH output → detected",
			tx: &parser.Transaction{
				Inputs:  inputs(1),
				Outputs: p2pkhOutputs(1, 50000),
			},
			want: true,
		},
		{
			// 2 P2PKH outputs, neither round, no asymmetry → detected.
			name: "2 P2PKH outputs, neither round, no asymmetry → detected",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 53700, ScriptPubKey: p2pkhScript()},
					{Value: 57432, ScriptPubKey: p2pkhScript()},
				},
			},
			want: true,
		},
		{
			// One of the two outputs is a round value → payment signal present.
			name: "2 outputs, same type, one round value → not detected",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 100000, ScriptPubKey: p2pkhScript()}, // round
					{Value: 73412, ScriptPubKey: p2pkhScript()},  // not round
				},
			},
			want: false,
		},
		{
			// 2:1 asymmetry triggers hasMeaningfulValueAsymmetry → not self-transfer.
			name: "2 outputs, same type, strong asymmetry (≥2:1) → not detected",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 200000, ScriptPubKey: p2pkhScript()},
					{Value: 99873, ScriptPubKey: p2pkhScript()},
				},
			},
			want: false,
		},
		{
			// OP_RETURN present → DetectOpReturn fires first.
			name: "OP_RETURN present → not detected",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 50000, ScriptPubKey: p2pkhScript()},
					{Value: 0, ScriptPubKey: opReturnScript()},
				},
			},
			want: false,
		},
		{
			// Batch-payment-shaped tx (1 input, 4 P2PKH outputs) → batch fires first.
			name: "batch-payment-shaped tx → not detected",
			tx: &parser.Transaction{
				Inputs:  inputs(1),
				Outputs: p2pkhOutputs(4, 10000),
			},
			want: false,
		},
		{
			// Consolidation-shaped tx (5 inputs, 1 dominant output) → consolidation fires first.
			name: "consolidation-shaped tx → not detected",
			tx: &parser.Transaction{
				Inputs:  inputs(5),
				Outputs: p2pkhOutputs(1, 1000000),
			},
			want: false,
		},
		{
			// All spendable outputs have unknown script type.
			name: "outputs with unknown script type only → not detected",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 50000, ScriptPubKey: unknownScript()},
				},
			},
			want: false,
		},
		{
			// 3 spendable outputs exceeds the ≤2 limit.
			name: "3 spendable outputs → not detected",
			tx: &parser.Transaction{
				Inputs:  inputs(1),
				Outputs: p2pkhOutputs(3, 33333),
			},
			want: false,
		},
		{
			// Mixed script types: 1 P2PKH + 1 P2WPKH — domCount < len(spendable).
			name: "2 outputs, different script types → not detected",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 53700, ScriptPubKey: p2pkhScript()},
					{Value: 57432, ScriptPubKey: p2wpkhScript()},
				},
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := analysis.DetectSelfTransfer(tc.tx)
			if got != tc.want {
				t.Errorf("DetectSelfTransfer = %v, want %v", got, tc.want)
			}
		})
	}
}

// =============================================================================
// Classification integration
// =============================================================================

func classify(tx *parser.Transaction) string {
	h := analysis.AnalyzeTransaction(tx, nil)
	return analysis.ClassifyTransaction(tx, h)
}

func TestClassification(t *testing.T) {
	type tc struct {
		name string
		tx   *parser.Transaction
		want string
	}
	cases := []tc{
		{
			name: "coinbase → unknown",
			tx: &parser.Transaction{
				Inputs:  []parser.TxInput{{Txid: coinbaseTxid(), Vout: 0xffffffff}},
				Outputs: p2pkhOutputs(1, 625000000),
			},
			want: "unknown",
		},
		{
			name: "op_return tx → unknown",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 50000, ScriptPubKey: p2pkhScript()},
					{Value: 0, ScriptPubKey: opReturnScript()},
				},
			},
			want: "unknown",
		},
		{
			// With self_transfer live, a single-output known-type tx is self_transfer.
			name: "plain 1-output P2PKH tx → self_transfer",
			tx: &parser.Transaction{
				Inputs:  inputs(1),
				Outputs: p2pkhOutputs(1, 100000),
			},
			want: "self_transfer",
		},
		{
			// simple_payment path: 1 output with unknown script type.
			// DetectSelfTransfer returns false when domType == "unknown".
			name: "1-output unknown-script tx → simple_payment",
			tx: &parser.Transaction{
				Inputs:  inputs(1),
				Outputs: []parser.TxOutput{{Value: 100000, ScriptPubKey: unknownScript()}},
			},
			want: "simple_payment",
		},
		{
			name: "plain 2-output tx → simple_payment",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 53700, ScriptPubKey: p2pkhScript()},
					{Value: 12345, ScriptPubKey: p2pkhScript()},
				},
			},
			want: "simple_payment",
		},
		{
			name: "consolidation wins over simple_payment",
			tx: &parser.Transaction{
				Inputs:  inputs(5),
				Outputs: p2pkhOutputs(1, 1000000),
			},
			want: "consolidation",
		},
		{
			name: "batch_payment wins over simple_payment",
			tx: &parser.Transaction{
				Inputs:  inputs(1),
				Outputs: p2pkhOutputs(4, 10000),
			},
			want: "batch_payment",
		},
		{
			// CIOH fires, but no consolidation/batch → 3 outputs → unknown
			name: "3 outputs with only CIOH → unknown",
			tx: &parser.Transaction{
				Inputs:  inputs(3),
				Outputs: p2pkhOutputs(3, 33333),
			},
			want: "unknown",
		},
		{
			// Consolidation wins classification even when CIOH also fires
			name: "consolidation priority: CIOH co-fires but consolidation wins",
			tx: &parser.Transaction{
				Inputs: inputs(6), // CIOH: >1 input; Consolidation: ≥5 inputs
				Outputs: []parser.TxOutput{
					{Value: 900000, ScriptPubKey: p2pkhScript()},
					{Value: 100000, ScriptPubKey: p2pkhScript()},
				},
			},
			want: "consolidation",
		},
		{
			// op_return disqualifies consolidation at heuristic level,
			// and classifier further returns unknown for any op_return tx
			name: "consolidation-shaped tx with OP_RETURN → unknown",
			tx: &parser.Transaction{
				Inputs: inputs(5),
				Outputs: []parser.TxOutput{
					{Value: 1000000, ScriptPubKey: p2pkhScript()},
					{Value: 0, ScriptPubKey: opReturnScript()},
				},
			},
			want: "unknown",
		},
		{
			// Self transfer: 1 input, 1 P2PKH output → self_transfer
			name: "self_transfer: 1 input, 1 P2PKH output → self_transfer",
			tx: &parser.Transaction{
				Inputs:  inputs(1),
				Outputs: p2pkhOutputs(1, 50000),
			},
			want: "self_transfer",
		},
		{
			// Self transfer: 2 P2PKH outputs, neither round, no asymmetry → self_transfer
			name: "self_transfer: 2 P2PKH outputs, neither round, no asymmetry → self_transfer",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 53700, ScriptPubKey: p2pkhScript()},
					{Value: 57432, ScriptPubKey: p2pkhScript()},
				},
			},
			want: "self_transfer",
		},
		{
			// Ordinary 2-output payment (change detection fires, different types) → simple_payment
			// Self transfer is NOT detected because script types differ and change fires.
			name: "simple_payment: 2-output different-type payment → simple_payment",
			tx: &parser.Transaction{
				Inputs: inputs(1),
				Outputs: []parser.TxOutput{
					{Value: 100000, ScriptPubKey: p2pkhScript()},  // round, P2PKH
					{Value: 73412, ScriptPubKey: p2wpkhScript()},  // non-round, P2WPKH
				},
			},
			want: "simple_payment",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classify(tc.tx)
			if got != tc.want {
				t.Errorf("ClassifyTransaction = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestClassifierPriorityBatchOverSelfTransfer verifies that batch_payment wins
// when both BatchPayment and SelfTransfer are set in the heuristics struct.
// (AnalyzeTransaction never produces this combination since DetectSelfTransfer
// calls DetectBatchPayment internally; this test exercises the classifier rule.)
func TestClassifierPriorityBatchOverSelfTransfer(t *testing.T) {
	tx := &parser.Transaction{Inputs: inputs(1), Outputs: p2pkhOutputs(1, 50000)}
	h := analysis.TxHeuristics{
		BatchPayment: analysis.HeuristicResult{Detected: true},
		SelfTransfer: analysis.HeuristicResult{Detected: true},
	}
	got := analysis.ClassifyTransaction(tx, h)
	if got != "batch_payment" {
		t.Errorf("expected batch_payment priority over self_transfer, got %s", got)
	}
}

// TestClassifierPriorityConsolidationOverSelfTransfer verifies that consolidation
// wins when both Consolidation and SelfTransfer are set in the heuristics struct.
func TestClassifierPriorityConsolidationOverSelfTransfer(t *testing.T) {
	tx := &parser.Transaction{Inputs: inputs(5), Outputs: p2pkhOutputs(1, 1000000)}
	h := analysis.TxHeuristics{
		Consolidation: analysis.HeuristicResult{Detected: true},
		SelfTransfer:  analysis.HeuristicResult{Detected: true},
	}
	got := analysis.ClassifyTransaction(tx, h)
	if got != "consolidation" {
		t.Errorf("expected consolidation priority over self_transfer, got %s", got)
	}
}
