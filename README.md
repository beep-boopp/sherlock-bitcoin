# Sherlock — Bitcoin Chain Analysis Engine

A from-scratch Bitcoin block analysis engine written in Go. Parses raw `blk*.dat` and `rev*.dat` binary files produced by Bitcoin Core, applies a suite of on-chain heuristics to every transaction, and surfaces results through a structured JSON API, Markdown reports, and an interactive web dashboard.

---

## What it does

Given a raw Bitcoin block file, Sherlock:

1. XOR-decodes and deserialises every block and transaction from the binary `blk*.dat` format (including SegWit witness data).
2. Matches each block to its corresponding undo data (`rev*.dat`) using a structural fingerprint rather than fragile positional indexing.
3. Computes fee rates per transaction (BIP141 virtual-byte model) using the prevout amounts recovered from undo records.
4. Applies six chain-analysis heuristics to every transaction.
5. Classifies each transaction into a behavioural category.
6. Writes a machine-readable JSON report and a human-readable Markdown report.
7. Serves the results through a local web UI for interactive exploration.

---

## Heuristics implemented

| ID | Name | Signal |
|---|---|---|
| `cioh` | Common Input Ownership | Multi-input co-spending implies shared wallet control |
| `change_detection` | Change Detection | Round-value + script-type divergence identifies the change output; emits `likely_change_index`, `method`, and `confidence` |
| `consolidation` | Consolidation | High input count, ≤2 outputs, dominant output value ≥70% |
| `batch_payment` | Batch Payment | ≤2 inputs, ≥4 spendable outputs with majority script type |
| `op_return` | OP_RETURN | Detects data-embedding / provably-unspendable outputs |
| `self_transfer` | Self Transfer | Same script type across all outputs, no round values, no asymmetry |

---

## Architecture

```
cmd/
  cli/        — CLI entry point: arg parsing, file I/O, JSON + Markdown output
  web/        — HTTP server: /api/health, POST /api/analyze, static frontend

internal/
  parser/     — Binary deserialisation of blk*.dat / rev*.dat (blocks, txs, undo coins)
  script/     — ScriptPubKey classification (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, OP_RETURN)
  analysis/   — Heuristic detectors, transaction classifier, JSON schema types
  pipeline/   — Shared analysis pipeline called by both CLI and web server
  report/     — Markdown report generator

public/       — Single-file web dashboard (Tailwind CSS, vanilla JS)
out/          — Pre-generated JSON + Markdown outputs for the included sample blocks
```

---

## JSON output shape

```json
{
  "ok": true,
  "mode": "chain_analysis",
  "file": "blk04330.dat",
  "block_count": 2,
  "analysis_summary": {
    "total_transactions_analyzed": 6608,
    "heuristics_applied": ["cioh", "change_detection", "consolidation", "batch_payment", "op_return", "self_transfer"],
    "flagged_transactions": 4321,
    "fee_rate_stats": { "min_sat_vb": 1.0, "median_sat_vb": 28.3, "mean_sat_vb": 45.1, "max_sat_vb": 812.0 }
  },
  "blocks": [
    {
      "block_hash": "<hex64>",
      "block_height": 840000,
      "tx_count": 3572,
      "transactions": [
        {
          "txid": "<hex64>",
          "heuristics": {
            "cioh": { "detected": true },
            "change_detection": {
              "detected": true,
              "likely_change_index": 1,
              "method": "script_type_match+round_value",
              "confidence": "high"
            }
          },
          "classification": "simple_payment"
        }
      ]
    }
  ]
}
```

---

## Usage

### Prerequisites

- Go 1.23+
- A `blk*.dat` / `rev*.dat` / `xor.dat` file set from Bitcoin Core

### CLI

```bash
./cli.sh --block <blk.dat> <rev.dat> <xor.dat>
# Writes: out/<stem>.json  out/<stem>.md
```

### Web UI

```bash
./web.sh          # starts on http://127.0.0.1:3000
# or: PORT=8080 ./web.sh
```

Upload `blk.dat`, `rev.dat`, and `xor.dat` via the UI, click **Analyze**, and explore results interactively.

### Run tests

```bash
go test ./internal/analysis/tests/...
```

---

## Design decisions

- **Structural fingerprint matching** — undo records are matched to blocks by encoding the non-coinbase input-count shape (`"<n>|<ins0>,<ins1>,..."`) rather than relying on positional index. This is safe when orphan blocks cause `blk*.dat` and `rev*.dat` to diverge.
- **BIP141 virtual bytes** — fee rates use `(nonWitnessBytes) + (witnessBytes / 4)` per the segwit discount specification.
- **Conservative heuristics** — each detector has an explicit priority chain; `self_transfer` only fires after all stronger signals are ruled out.
- **Enriched change detection** — `change_detection` is the only heuristic that emits structured metadata beyond a boolean, because its two detection branches (`script_type_match` vs `value_asymmetry`) have meaningfully different evidence strengths.

---

## License

MIT
