# Approach

This document describes the chain analysis approach implemented in Sherlock, covering each heuristic, the overall architecture, design decisions, and references.

---

## Heuristics Implemented

### 1. Common Input Ownership Heuristic (CIOH)

**What it detects:**
Any transaction with more than one input implies that all input UTXOs are controlled by the same wallet, since a single private key (or coordinated set of keys) must sign all inputs.

**How it is detected/computed:**
`cioh = len(tx.Inputs) > 1`. If the transaction has multiple inputs, the flag is set to `true`.

**Confidence model:**
High confidence as a clustering signal. CoinJoin transactions are a known false positive — multiple parties co-sign a single transaction. We do not currently distinguish CoinJoin from ordinary multi-input spends.

**Limitations:**
- CoinJoin transactions produce false positives (all inputs appear co-owned but belong to different wallets).
- Pay-to-many consolidation transactions are correctly detected but may not represent meaningful privacy leakage.

---

### 2. Change Detection

**What it detects:**
The presence of a change output — a UTXO sent back to the sender as "change" after a payment.

**How it is detected/computed:**
The heuristic applies only to transactions with exactly 2 outputs. Exactly one output must be a positive round multiple of 10,000 satoshis — treated as the intentional payment amount — while the other is the uneven remainder treated as change. The non-round output is recorded as the `likely_change_index`.

A second corroborating signal is required, and its strength determines the reported confidence:

- **Different script types** (e.g. P2PKH recipient, P2WPKH sender change): fires immediately with `method = "script_type_match+round_value"` and `confidence = "high"`. Script-type divergence across sender and recipient is common across wallet generations.
- **Same script type + ≥2:1 value asymmetry**: fires with `method = "value_asymmetry+round_value"` and `confidence = "medium"`. Without script-type evidence, the large value ratio is the only supporting signal.

When detection fires, the engine returns structured metadata alongside the boolean flag:

```json
{
  "detected": true,
  "likely_change_index": 1,
  "method": "script_type_match+round_value",
  "confidence": "high"
}
```

When detection does not fire, the output is compact: `{ "detected": false }`.

This conservative two-stage check fires less often than pure round-number matching but is more credible when it does.

**Confidence model:**
- `high`: script-type divergence plus round-value evidence — two independent signals agree.
- `medium`: same-type outputs with asymmetric values — round-value is the primary signal; asymmetry provides secondary support.

Both confidence levels are heuristic estimates, not ground truth. The round-number threshold (10,000 sats) is a fixed parameter; not all payments are round amounts, and a confident result should be treated as a probabilistic indicator rather than a definitive attribution.

**Limitations:**
- Only triggers on exactly 2-output transactions.
- Same-type, near-equal value transactions are intentionally not flagged even when one value happens to be round.
- The `likely_change_index` is inferred entirely from current output structure (value roundness and script type). The heuristic does not inspect previous-output ownership or address history, so the index is a best-guess inference, not a verified attribution.

---

### 3. Batch Payment Detection

**What it detects:**
Transactions where a single entity distributes funds to many recipients in one transaction to save on fees. Common in exchanges, mining pools, and payment processors.

**How it is detected/computed:**
- At most 2 inputs (single payer with few UTXOs)
- At least 4 **spendable** outputs (OP_RETURN outputs excluded from count)
- A strict majority (>50%) of spendable outputs share the same script type

OP_RETURN outputs are excluded because they are unspendable and do not represent recipients.

**Confidence model:**
Medium confidence. The thresholds are conservative to minimise false positives.

**Limitations:**
- Does not distinguish batch payments from other high-fan-out patterns (e.g., certain CoinJoin structures).
- Requiring a majority script type reduces recall but improves precision.

---

### 4. Consolidation

**What it detects:**
Transactions that sweep many UTXOs into a small number of outputs — a common wallet maintenance pattern to merge dust and reduce future fee costs.

**How it is detected/computed:**
- At least 5 inputs (many UTXOs consumed)
- At most 2 outputs (consolidated target)
- Largest output carries ≥70% of total output value (ruling out splits)
- OP_RETURN present → not detected (a consolidation sweep has no data payload)

**Confidence model:**
Medium-high confidence. The ≥70% dominance check and OP_RETURN guard significantly reduce false positives compared to a pure count-based rule.

**Limitations:**
- The 70% dominance threshold is fixed; tuning it changes the precision/recall trade-off.
- Transactions with many inputs and very unequal outputs that don't meet the 70% threshold are missed.

---

### 5. OP_RETURN

**What it detects:**
Transactions that include at least one `OP_RETURN` output, which embeds arbitrary data in the blockchain and renders the associated satoshis unspendable.

**How it is detected/computed:**
Each output's `ScriptPubKey` is classified using `script.ClassifyOutputScript`. If any output returns `"op_return"` (script starts with `0x6a`), the flag is set.

**Confidence model:**
Deterministic — no false positives or false negatives.

**Limitations:**
- Does not identify what data is embedded (Omni Layer, OpenTimestamps, arbitrary metadata, etc.).
- A transaction with an OP_RETURN output may still perform normal payments in other outputs.

---

### 6. Self Transfer

**What it detects:**
Transactions that appear to move funds internally within the same wallet — a common pattern when wallets reorganise UTXOs, rotate addresses, or pre-split coins without paying an external recipient.

**How it is detected/computed:**
The detector is conservative and returns false whenever a stronger heuristic already applies. The full rule:

1. OP_RETURN present → not detected (excluded from self-transfer category)
2. Consolidation detected → not detected (consolidation is the stronger signal)
3. Batch payment detected → not detected (batch is the stronger signal)
4. Build spendable outputs (excluding OP_RETURN)
5. Not 1 or 2 spendable outputs → not detected
6. All spendable outputs must share a single **known** (non-`unknown`) script type
7. Change detection must be false (a payment+change pattern is a more specific reading)
8. If 1 spendable output → **detected** (classic sweep-to-self)
9. If 2 spendable outputs:
   - Neither output may be a round value (round = payment signal)
   - No meaningful value asymmetry (≥2:1 ratio) allowed
   - If both conditions pass → **detected**

**Confidence model:**
Conservative. The rule deliberately avoids flagging transactions that show any payment or change signal. False negatives (missed self-transfers) are preferred over stealing classifications from other categories.

**Limitations:**
- Without prevout script data we cannot confirm the destination address belongs to the same wallet — this is structural inference only.
- Transactions that move funds between wallet types (e.g., P2PKH → P2WPKH migration) will not be detected because the script types differ.
- Round-value internal transfers (e.g., sweeping exactly 0.01 BTC) will not be detected.

---

## Architecture Overview

The solution is written in Go and organised into four internal packages:

- **`internal/parser`**: Reads and XOR-decodes `blk*.dat` / `rev*.dat` files, extracts block payloads, parses Bitcoin transaction binary format (including SegWit), computes txids, and decodes undo coin data.
- **`internal/script`**: Classifies `ScriptPubKey` byte patterns into named script types (`p2pkh`, `p2sh`, `p2wpkh`, `p2wsh`, `p2tr`, `op_return`, `unknown`) and derives human-readable addresses.
- **`internal/analysis`**: Implements six heuristics (`AnalyzeTransaction`), transaction classification (`ClassifyTransaction`), and defines all JSON output schema types. Most heuristics emit a boolean `detected` flag; `change_detection` additionally emits `likely_change_index`, `method`, and `confidence` when detected.
- **`internal/report`**: Generates human-readable Markdown reports from the structured analysis output.

Data flows as follows:
1. `cli.sh` compiles the Go binary and invokes `cmd/cli/main.go`.
2. `main.go` extracts all blocks and undo payloads from the fixture files.
3. Before the main block loop, all undo records are pre-parsed into a structural fingerprint map. Each fingerprint encodes the non-coinbase input-count shape of the undo data (`"<count>|<inputs0>,<inputs1>,..."`) to enable deterministic blk/rev matching without relying on positional index alignment.
4. For each block, all transactions are parsed in a first pass to build the block fingerprint. The fingerprint is looked up in the undo map; only unique matches are accepted for fee calculation.
5. For every transaction in every block, all six heuristics are applied and a classification is assigned. Flagged counts are aggregated across all blocks.
6. Results are serialised to `out/<blk_stem>.json` and `out/<blk_stem>.md`.

---

## Classification

Classification translates heuristic evidence into a single behavioral label. Heuristics are the evidence; classification is the story.

Priority order (first match wins):

| Priority | Condition | Label |
|---|---|---|
| 1 | Coinbase transaction | `unknown` |
| 2 | OP_RETURN detected | `unknown` |
| 3 | Consolidation detected | `consolidation` |
| 4 | Batch payment detected | `batch_payment` |
| 5 | Self transfer detected | `self_transfer` |
| 6 | ≤2 outputs, no other signal | `simple_payment` |
| 7 | Fallback | `unknown` |

---

## Trade-offs and Design Decisions

- **SegWit vbytes**: Virtual size is computed as `nonWitnessBytes + witnessBytes/4` per BIP141, where `nonWitnessBytes = tx.Size - tx.WitnessBytes`.
- **Structural fingerprint undo matching**: `blk*.dat` and `rev*.dat` are matched using a structural fingerprint (non-coinbase input-count shape per block) rather than positional index. This is safer than `undo[i] == block[i]` when orphan or stale blocks cause the files to diverge. Ambiguous matches (two undo records with identical shape) are rejected rather than guessed.
- **`blocks[0]` only for transactions array**: Downstream tooling (the "Discord rule") expects only the first block to carry a full transaction list. Subsequent blocks carry an empty `[]` array.
- **Round-number threshold**: 10,000 sats was chosen as a threshold large enough to filter noise while still catching common round-satoshi payment patterns.
- **Self-transfer conservatism**: The `self_transfer` heuristic intentionally defers to all other heuristics and requires strict same-type, non-round, symmetric outputs. This keeps `simple_payment` as the dominant bucket for small transactions and prevents over-classification.
- **Enriched `change_detection` output**: `change_detection` is the only heuristic that returns structured metadata beyond a boolean flag (`likely_change_index`, `method`, `confidence`). This is justified because the two detection branches produce meaningfully different evidence strengths (script-type divergence vs. value asymmetry alone), making a graded confidence signal honest and useful. Other heuristics remain boolean because surfacing a confidence value would imply precision we do not actually have.

---

## References

- [BIP141 — Segregated Witness](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki)
- [BIP34 — Block v2, Height in Coinbase](https://github.com/bitcoin/bips/blob/master/bip-0034.mediawiki)
- [Bitcoin Developer Reference — Transaction Serialization](https://developer.bitcoin.org/reference/transactions.html)
- Androulaki et al., "Evaluating User Privacy in Bitcoin" (2012) — foundational CIOH paper
- Meiklejohn et al., "A Fistful of Bitcoins" (2013) — heuristic clustering analysis
