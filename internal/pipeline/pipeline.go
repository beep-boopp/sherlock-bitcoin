// Package pipeline contains the shared block-file analysis pipeline used by
// both the CLI (cmd/cli) and the web server (cmd/web). It exposes a single
// entry point, AnalyzeBlockFiles, that performs the full analysis and returns
// structured results without writing any files.
package pipeline

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"sherlock/internal/analysis"
	"sherlock/internal/parser"
	"sherlock/internal/report"
	"sherlock/internal/script"
)

// undoMatchCandidate holds a pre-parsed undo record and its original index,
// stored in the fingerprint map so ambiguous matches can be detected.
type undoMatchCandidate struct {
	vectors [][]parser.UndoCoin
	undoIdx int
}

// blockTx is a fully parsed transaction with its computed txid.
type blockTx struct {
	tx   *parser.Transaction
	txid string
}

// buildUndoFingerprint constructs the structural fingerprint for a set of
// parsed undo vectors: "<count>|<inputs0>,<inputs1>,..."
func buildUndoFingerprint(vectors [][]parser.UndoCoin) string {
	counts := make([]string, len(vectors))
	for i, v := range vectors {
		counts[i] = strconv.Itoa(len(v))
	}
	return fmt.Sprintf("%d|%s", len(vectors), strings.Join(counts, ","))
}

// buildBlockFingerprint constructs the structural fingerprint for the
// non-coinbase transactions in a block: "<count>|<inputs0>,<inputs1>,..."
func buildBlockFingerprint(nonCoinbaseTxs []blockTx) string {
	counts := make([]string, len(nonCoinbaseTxs))
	for i, bt := range nonCoinbaseTxs {
		counts[i] = strconv.Itoa(len(bt.tx.Inputs))
	}
	return fmt.Sprintf("%d|%s", len(nonCoinbaseTxs), strings.Join(counts, ","))
}

// computeStats computes min/max/median/mean fee rates from a slice.
func computeStats(rates []float64) analysis.FeeRateStats {
	if len(rates) == 0 {
		return analysis.FeeRateStats{}
	}
	sorted := make([]float64, len(rates))
	copy(sorted, rates)
	sort.Float64s(sorted)
	n := len(sorted)
	minVal := sorted[0]
	maxVal := sorted[n-1]
	var median float64
	if n%2 == 1 {
		median = sorted[n/2]
	} else {
		median = (sorted[n/2-1] + sorted[n/2]) / 2.0
	}
	sum := 0.0
	for _, v := range sorted {
		sum += v
	}
	mean := sum / float64(n)
	round := func(v float64) float64 {
		return math.Round(v*10000) / 10000
	}
	return analysis.FeeRateStats{
		MinSatVb:    round(minVal),
		MaxSatVb:    round(maxVal),
		MedianSatVb: round(median),
		MeanSatVb:   round(mean),
	}
}

func mergeScriptTypes(dst, src map[string]int) {
	for k, v := range src {
		dst[k] += v
	}
}

// heuristicsApplied is the canonical ordered list of heuristic IDs.
var heuristicsApplied = []string{
	"cioh", "change_detection", "consolidation", "batch_payment", "op_return", "self_transfer",
}

// AnalyzeBlockFiles runs the full analysis pipeline on the provided block,
// undo, and xor files. It returns the completed AnalysisReport and the
// per-block Markdown summaries. No files are written.
func AnalyzeBlockFiles(blkPath, revPath, xorPath string) (analysis.AnalysisReport, []report.BlockMarkdownSummary, error) {
	blockRecs, err := parser.ExtractAllBlocks(blkPath, xorPath)
	if err != nil {
		return analysis.AnalysisReport{}, nil, fmt.Errorf("extract blocks: %w", err)
	}

	undos, err := parser.ExtractAllUndoData(revPath, xorPath)
	if err != nil {
		return analysis.AnalysisReport{}, nil, fmt.Errorf("extract undo data: %w", err)
	}

	// Pre-parse all undo records into a fingerprint map.
	undoMap := make(map[string][]undoMatchCandidate)
	for i, undoRec := range undos {
		vectors, err := parser.ParseUndoRecords(undoRec.RawPayload)
		if err != nil {
			continue
		}
		fp := buildUndoFingerprint(vectors)
		undoMap[fp] = append(undoMap[fp], undoMatchCandidate{vectors: vectors, undoIdx: i})
	}

	blockResults := make([]analysis.BlockResult, 0, len(blockRecs))
	mdSummaries := make([]report.BlockMarkdownSummary, 0, len(blockRecs))
	allFeeRates := make([]float64, 0)
	fileScriptTypes := map[string]int{}
	fileFlagged := 0

	for blockIdx, blockRec := range blockRecs {
		header, br, err := parser.ParseBlock(blockRec.RawBytes)
		if err != nil {
			return analysis.AnalysisReport{}, nil, fmt.Errorf("block %d: parse header: %w", blockIdx, err)
		}

		// First pass: parse all transactions.
		parsedTxs := make([]blockTx, 0, int(header.TxCount))
		for txIdx := 0; txIdx < int(header.TxCount); txIdx++ {
			startCursor := br.Cursor()
			tx, err := parser.ParseTxFromReader(br)
			if err != nil {
				return analysis.AnalysisReport{}, nil, fmt.Errorf("block %d tx %d: %w", blockIdx, txIdx, err)
			}
			txid := parser.ComputeTxID(blockRec.RawBytes, startCursor, tx)
			parsedTxs = append(parsedTxs, blockTx{tx: tx, txid: txid})
		}

		blockHeight := -1
		if len(parsedTxs) > 0 && len(parsedTxs[0].tx.Inputs) > 0 {
			blockHeight = parser.DecodeCoinbaseHeight(parsedTxs[0].tx.Inputs[0].ScriptSig)
		}

		// Match undo record by structural fingerprint.
		nonCoinbaseTxs := parsedTxs[1:]
		blockFP := buildBlockFingerprint(nonCoinbaseTxs)

		hasValidUndo := false
		var matchedUndo [][]parser.UndoCoin
		candidates := undoMap[blockFP]
		if len(candidates) == 1 {
			matchedUndo = candidates[0].vectors
			hasValidUndo = true
		}

		blockFeeRates := make([]float64, 0)
		blockScriptTypes := map[string]int{}
		txList := make([]analysis.TxAnalysis, 0)
		blockFlagged := 0
		heuristicCounts := map[string]int{}
		notableTxs := make([]report.NotableTx, 0, 3)

		// Second pass: analyse each transaction.
		for txIdx, ptx := range parsedTxs {
			tx := ptx.tx
			txid := ptx.txid

			for _, out := range tx.Outputs {
				st := script.ClassifyOutputScript(out.ScriptPubKey)
				blockScriptTypes[st]++
			}

			if txIdx > 0 && hasValidUndo {
				undoIdx := txIdx - 1
				if undoIdx < len(matchedUndo) && len(matchedUndo[undoIdx]) == len(tx.Inputs) {
					inputSum := uint64(0)
					for _, coin := range matchedUndo[undoIdx] {
						inputSum += coin.Amount
					}
					outputSum := uint64(0)
					for _, out := range tx.Outputs {
						outputSum += out.Value
					}
					if inputSum >= outputSum {
						fee := inputSum - outputSum
						nonWitness := tx.Size - tx.WitnessBytes
						vbytes := float64(nonWitness) + float64(tx.WitnessBytes)/4.0
						if vbytes > 0 {
							feeRate := float64(fee) / vbytes
							blockFeeRates = append(blockFeeRates, feeRate)
							allFeeRates = append(allFeeRates, feeRate)
						}
					}
				}
			}

			heuristics := analysis.AnalyzeTransaction(tx, nil)
			classification := analysis.ClassifyTransaction(tx, heuristics)

			if heuristics.CIOH.Detected || heuristics.ChangeDetection.Detected ||
				heuristics.BatchPayment.Detected || heuristics.Consolidation.Detected ||
				heuristics.OpReturn.Detected || heuristics.SelfTransfer.Detected {
				blockFlagged++
				fileFlagged++
			}

			// Heuristic counts for Markdown.
			if heuristics.CIOH.Detected {
				heuristicCounts["cioh"]++
			}
			if heuristics.ChangeDetection.Detected {
				heuristicCounts["change_detection"]++
			}
			if heuristics.Consolidation.Detected {
				heuristicCounts["consolidation"]++
			}
			if heuristics.BatchPayment.Detected {
				heuristicCounts["batch_payment"]++
			}
			if heuristics.OpReturn.Detected {
				heuristicCounts["op_return"]++
			}
			if heuristics.SelfTransfer.Detected {
				heuristicCounts["self_transfer"]++
			}

			// Notable transactions for Markdown (cap at 3 per block).
			if len(notableTxs) < 3 {
				var reason string
				switch classification {
				case "consolidation":
					reason = "many-input consolidation"
				case "batch_payment":
					reason = "one-to-many batch payment"
				case "self_transfer":
					reason = "same-wallet self transfer"
				default:
					if heuristics.OpReturn.Detected {
						reason = "data-carrying OP_RETURN transaction"
					}
				}
				if reason != "" {
					notableTxs = append(notableTxs, report.NotableTx{
						Txid:           txid,
						Classification: classification,
						Reason:         reason,
					})
				}
			}

			// Full transaction entries for blocks[0] only.
			if blockIdx == 0 {
				txList = append(txList, analysis.TxAnalysis{
					Txid:           txid,
					Heuristics:     heuristics,
					Classification: classification,
				})
			}
		}

		mergeScriptTypes(fileScriptTypes, blockScriptTypes)

		heurApplied := make([]string, len(heuristicsApplied))
		copy(heurApplied, heuristicsApplied)

		blockResults = append(blockResults, analysis.BlockResult{
			BlockHash:   header.BlockHash,
			BlockHeight: blockHeight,
			TxCount:     int(header.TxCount),
			AnalysisSummary: analysis.AnalysisSummary{
				TotalTransactionsAnalyzed: int(header.TxCount),
				HeuristicsApplied:         heurApplied,
				FlaggedTransactions:       blockFlagged,
				ScriptTypeDistribution:    blockScriptTypes,
				FeeRateStats:              computeStats(blockFeeRates),
			},
			Transactions: txList,
		})

		mdSummaries = append(mdSummaries, report.BlockMarkdownSummary{
			BlockHash:           header.BlockHash,
			BlockHeight:         blockHeight,
			Timestamp:           header.Timestamp,
			TxCount:             int(header.TxCount),
			HeuristicCounts:     heuristicCounts,
			NotableTransactions: notableTxs,
		})
	}

	totalTxs := 0
	for _, b := range blockResults {
		totalTxs += b.TxCount
	}

	fileHeurApplied := make([]string, len(heuristicsApplied))
	copy(fileHeurApplied, heuristicsApplied)

	rep := analysis.AnalysisReport{
		Ok:         true,
		Mode:       "chain_analysis",
		File:       blkPath,
		BlockCount: len(blockRecs),
		AnalysisSummary: analysis.AnalysisSummary{
			TotalTransactionsAnalyzed: totalTxs,
			HeuristicsApplied:         fileHeurApplied,
			FlaggedTransactions:       fileFlagged,
			ScriptTypeDistribution:    fileScriptTypes,
			FeeRateStats:              computeStats(allFeeRates),
		},
		Blocks: blockResults,
	}

	return rep, mdSummaries, nil
}
