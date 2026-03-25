package report

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"sherlock/internal/analysis"
)

// NotableTx is a report-only record of a transaction worth highlighting.
type NotableTx struct {
	Txid           string
	Classification string
	Reason         string
}

// BlockMarkdownSummary holds per-block data collected during analysis,
// used exclusively for Markdown report generation. It is not part of the
// JSON output schema.
type BlockMarkdownSummary struct {
	BlockHash           string
	BlockHeight         int
	Timestamp           uint32
	TxCount             int
	HeuristicCounts     map[string]int
	NotableTransactions []NotableTx
}

// heuristicRows defines the fixed display order for all heuristic tables,
// preventing map-iteration order from leaking into rendered output.
var heuristicRows = []struct {
	key   string
	label string
}{
	{"cioh", "CIOH"},
	{"change_detection", "Change Detection"},
	{"consolidation", "Consolidation"},
	{"batch_payment", "Batch Payment"},
	{"op_return", "OP_RETURN"},
	{"self_transfer", "Self Transfer"},
}

// GenerateMarkdownReport writes a human-readable Markdown report to outputPath.
// mdSummaries carries per-block aggregate data collected during analysis and
// is used for all per-block sections and the file-level heuristic totals.
func GenerateMarkdownReport(rep analysis.AnalysisReport, mdSummaries []BlockMarkdownSummary, outputPath string) error {
	var sb strings.Builder

	sb.WriteString("# Block Analysis Report\n\n")

	// File Overview
	sb.WriteString("## File Overview\n\n")
	sb.WriteString(fmt.Sprintf("- **Source file**: %s\n", rep.File))
	sb.WriteString(fmt.Sprintf("- **Blocks**: %d\n", rep.BlockCount))
	sb.WriteString(fmt.Sprintf("- **Total Transactions Analyzed**: %d\n", rep.AnalysisSummary.TotalTransactionsAnalyzed))
	sb.WriteString("\n")

	// Summary Statistics
	sb.WriteString("## Summary Statistics\n\n")
	sb.WriteString(fmt.Sprintf("- **Flagged Transactions**: %d\n", rep.AnalysisSummary.FlaggedTransactions))
	sb.WriteString(fmt.Sprintf("- **Heuristics Applied**: %s\n", strings.Join(rep.AnalysisSummary.HeuristicsApplied, ", ")))
	sb.WriteString("\n")

	fs := rep.AnalysisSummary.FeeRateStats
	sb.WriteString("### Fee Rate Distribution (sat/vB)\n\n")
	sb.WriteString(fmt.Sprintf("- **Min**: %.4f\n", fs.MinSatVb))
	sb.WriteString(fmt.Sprintf("- **Median**: %.4f\n", fs.MedianSatVb))
	sb.WriteString(fmt.Sprintf("- **Mean**: %.4f\n", fs.MeanSatVb))
	sb.WriteString(fmt.Sprintf("- **Max**: %.4f\n", fs.MaxSatVb))
	sb.WriteString("\n")

	sb.WriteString("### Script Type Breakdown\n\n")
	sb.WriteString("| Script Type | Count |\n")
	sb.WriteString("| ----------- | ----- |\n")
	dist := rep.AnalysisSummary.ScriptTypeDistribution
	keys := make([]string, 0, len(dist))
	for k := range dist {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sb.WriteString(fmt.Sprintf("| %s | %d |\n", k, dist[k]))
	}
	sb.WriteString("\n")

	// File-Level Heuristic Findings — aggregated across all blocks from mdSummaries.
	sb.WriteString("## File-Level Heuristic Findings\n\n")
	sb.WriteString("| Heuristic | Count |\n")
	sb.WriteString("|-----------|-------|\n")
	totals := map[string]int{}
	for _, bms := range mdSummaries {
		for k, v := range bms.HeuristicCounts {
			totals[k] += v
		}
	}
	for _, row := range heuristicRows {
		sb.WriteString(fmt.Sprintf("| %s | %d |\n", row.label, totals[row.key]))
	}
	sb.WriteString("\n")

	// Per-Block Analysis
	sb.WriteString("## Per-Block Analysis\n\n")
	for _, bms := range mdSummaries {
		ts := time.Unix(int64(bms.Timestamp), 0).UTC().Format(time.RFC3339)
		sb.WriteString(fmt.Sprintf("### Block %d\n\n", bms.BlockHeight))
		sb.WriteString(fmt.Sprintf("- **Hash**: `%s`\n", bms.BlockHash))
		sb.WriteString(fmt.Sprintf("- **Height**: %d\n", bms.BlockHeight))
		sb.WriteString(fmt.Sprintf("- **Timestamp**: %s\n", ts))
		sb.WriteString(fmt.Sprintf("- **Transactions**: %d\n", bms.TxCount))
		sb.WriteString("\n")

		sb.WriteString("#### Per-Heuristic Findings\n\n")
		sb.WriteString("| Heuristic | Count |\n")
		sb.WriteString("|-----------|-------|\n")
		for _, row := range heuristicRows {
			sb.WriteString(fmt.Sprintf("| %s | %d |\n", row.label, bms.HeuristicCounts[row.key]))
		}
		sb.WriteString("\n")

		sb.WriteString("#### Notable Transactions\n\n")
		if len(bms.NotableTransactions) == 0 {
			sb.WriteString("No notable transactions identified.\n")
		} else {
			sb.WriteString("| TXID | Classification | Reason |\n")
			sb.WriteString("|------|----------------|--------|\n")
			for _, ntx := range bms.NotableTransactions {
				sb.WriteString(fmt.Sprintf("| `%s` | %s | %s |\n", ntx.Txid, ntx.Classification, ntx.Reason))
			}
		}
		sb.WriteString("\n")
	}

	return os.WriteFile(outputPath, []byte(sb.String()), 0644)
}
