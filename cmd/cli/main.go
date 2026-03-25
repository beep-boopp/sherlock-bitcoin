package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sherlock/internal/pipeline"
	"sherlock/internal/report"
)

// errorResponse is the structured error JSON written to stdout on failure.
type errorResponse struct {
	Ok    bool      `json:"ok"`
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeErrorJSON(code, message string) {
	resp := errorResponse{
		Ok:    false,
		Error: errorBody{Code: code, Message: message},
	}
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(resp)
}

func fatal(code, message string) {
	writeErrorJSON(code, message)
	os.Exit(1)
}

func main() {
	args := os.Args[1:]

	if len(args) < 1 || args[0] != "--block" {
		fatal("INVALID_ARGS", "Usage: sherlock_cli --block <blk.dat> <rev.dat> <xor.dat>")
	}
	if len(args) < 4 {
		fatal("INVALID_ARGS", "Block mode requires: --block <blk.dat> <rev.dat> <xor.dat>")
	}

	blkPath := args[1]
	revPath := args[2]
	xorPath := args[3]

	for _, f := range []string{blkPath, revPath, xorPath} {
		if _, err := os.Stat(f); err != nil {
			fatal("FILE_NOT_FOUND", fmt.Sprintf("File not found: %s", f))
		}
	}

	if err := os.MkdirAll("out", 0755); err != nil {
		fatal("IO_ERROR", fmt.Sprintf("Failed to create out directory: %v", err))
	}

	rep, mdSummaries, err := pipeline.AnalyzeBlockFiles(blkPath, revPath, xorPath)
	if err != nil {
		fatal("ANALYSIS_FAILED", fmt.Sprintf("Analysis failed: %v", err))
	}

	// The CLI sets file to the basename only; the pipeline stores the raw path.
	base := filepath.Base(blkPath)
	rep.File = base
	blkStem := strings.TrimSuffix(base, filepath.Ext(base))

	// --- Write JSON output ---
	outPath := filepath.Join("out", blkStem+".json")
	outFile, err := os.Create(outPath)
	if err != nil {
		fatal("IO_ERROR", fmt.Sprintf("Failed to create output file %s: %v", outPath, err))
	}
	defer outFile.Close()

	enc := json.NewEncoder(outFile)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fatal("IO_ERROR", fmt.Sprintf("Failed to write JSON: %v", err))
	}

	totalTxs := rep.AnalysisSummary.TotalTransactionsAnalyzed
	fmt.Fprintf(os.Stderr, "Wrote %s (%d blocks, %d total transactions)\n", outPath, rep.BlockCount, totalTxs)

	// --- Write Markdown report ---
	mdPath := filepath.Join("out", blkStem+".md")
	if err := report.GenerateMarkdownReport(rep, mdSummaries, mdPath); err != nil {
		fatal("IO_ERROR", fmt.Sprintf("Failed to write Markdown report %s: %v", mdPath, err))
	}
	fmt.Fprintf(os.Stderr, "Wrote %s\n", mdPath)

	os.Exit(0)
}
