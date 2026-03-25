package analysis

import (
	"strings"

	"sherlock/internal/parser"
)

// isCoinbase returns true when tx matches the Bitcoin coinbase pattern:
// exactly one input whose prevout txid is all-zero and vout is 0xffffffff.
func isCoinbase(tx *parser.Transaction) bool {
	if len(tx.Inputs) != 1 {
		return false
	}
	inp := tx.Inputs[0]
	return strings.Count(inp.Txid, "0") == len(inp.Txid) &&
		inp.Vout == 0xffffffff
}

// ClassifyTransaction returns a single classification string for a transaction.
// Heuristics are the evidence; classification is the behavioral story.
//
// Priority order:
//  1. coinbase            → "unknown"       (block-reward tx, not a user payment)
//  2. op_return present   → "unknown"       (data embed / burn, not a payment)
//  3. consolidation       → "consolidation" (UTXO sweep, strongest structural signal)
//  4. batch_payment       → "batch_payment" (one-to-many disbursement)
//  5. self_transfer       → "self_transfer" (wallet-internal move, same script type)
//  6. ≤2 spendable outputs→ "simple_payment" (default for small fan-out payments)
//  7. fallback            → "unknown"
func ClassifyTransaction(tx *parser.Transaction, heuristics TxHeuristics) string {
	if isCoinbase(tx) {
		return "unknown"
	}
	if heuristics.OpReturn.Detected {
		return "unknown"
	}
	if heuristics.Consolidation.Detected {
		return "consolidation"
	}
	if heuristics.BatchPayment.Detected {
		return "batch_payment"
	}
	if heuristics.SelfTransfer.Detected {
		return "self_transfer"
	}
	if len(tx.Outputs) <= 2 {
		return "simple_payment"
	}
	return "unknown"
}
