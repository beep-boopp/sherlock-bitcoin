package analysis

// FeeRateStats holds fee rate statistics (sat/vbyte) across a set of transactions.
type FeeRateStats struct {
	MinSatVb    float64 `json:"min_sat_vb"`
	MaxSatVb    float64 `json:"max_sat_vb"`
	MedianSatVb float64 `json:"median_sat_vb"`
	MeanSatVb   float64 `json:"mean_sat_vb"`
}

// HeuristicResult is the base result for every heuristic — always has a detected flag.
type HeuristicResult struct {
	Detected bool `json:"detected"`
}

// ChangeDetectionResult is the enriched result for the change_detection heuristic.
// When Detected is false the optional fields are omitted from JSON output.
type ChangeDetectionResult struct {
	Detected          bool   `json:"detected"`
	LikelyChangeIndex *int   `json:"likely_change_index,omitempty"`
	Method            string `json:"method,omitempty"`
	Confidence        string `json:"confidence,omitempty"`
}

// TxHeuristics holds results for all 6 heuristics.
type TxHeuristics struct {
	CIOH            HeuristicResult       `json:"cioh"`
	ChangeDetection ChangeDetectionResult `json:"change_detection"`
	Consolidation   HeuristicResult       `json:"consolidation"`
	BatchPayment    HeuristicResult       `json:"batch_payment"`
	OpReturn        HeuristicResult       `json:"op_return"`
	SelfTransfer    HeuristicResult       `json:"self_transfer"`
}

// TxAnalysis is the per-transaction analysis result included in blocks[0].transactions.
type TxAnalysis struct {
	Txid           string       `json:"txid"`
	Heuristics     TxHeuristics `json:"heuristics"`
	Classification string       `json:"classification"`
}

// AnalysisSummary is the summary block used at both file-level and per-block level.
type AnalysisSummary struct {
	TotalTransactionsAnalyzed int            `json:"total_transactions_analyzed"`
	HeuristicsApplied         []string       `json:"heuristics_applied"`
	FlaggedTransactions       int            `json:"flagged_transactions"`
	ScriptTypeDistribution    map[string]int `json:"script_type_distribution"`
	FeeRateStats              FeeRateStats   `json:"fee_rate_stats"`
}

// BlockResult holds the analysis result for a single block.
// Transactions is always initialized (never nil) so it serializes as [] not null.
// For blocks[0] it is fully populated; for subsequent blocks it is empty.
type BlockResult struct {
	BlockHash       string          `json:"block_hash"`
	BlockHeight     int             `json:"block_height"`
	TxCount         int             `json:"tx_count"`
	AnalysisSummary AnalysisSummary `json:"analysis_summary"`
	Transactions    []TxAnalysis    `json:"transactions"`
}

// AnalysisReport is the top-level JSON output written to out/<blk_stem>.json.
type AnalysisReport struct {
	Ok              bool            `json:"ok"`
	Mode            string          `json:"mode"`
	File            string          `json:"file"`
	BlockCount      int             `json:"block_count"`
	AnalysisSummary AnalysisSummary `json:"analysis_summary"`
	Blocks          []BlockResult   `json:"blocks"`
}
