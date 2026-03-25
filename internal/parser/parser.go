package parser

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// TxInput represents a single input (vin) in a transaction
type TxInput struct {
	Txid      string
	Vout      uint32
	ScriptSig []byte
	Sequence  uint32
	Witness   [][]byte // Only populated if SegWit
}

// TxOutput represents a single output (vout) in a transaction
type TxOutput struct {
	Value        uint64
	ScriptPubKey []byte
}

// Transaction represents the fully parsed raw transaction
type Transaction struct {
	Version  int32
	IsSegwit bool
	Inputs   []TxInput
	Outputs  []TxOutput
	Locktime uint32

	// Raw byte metrics needed for the final JSON
	Size         int
	WitnessBytes int
}

// ByteReader helps us read sequentially through the raw transaction bytes
type ByteReader struct {
	data   []byte
	cursor int
}

func NewByteReader(data []byte) *ByteReader {
	return &ByteReader{data: data, cursor: 0}
}

// ReadBytes reads 'n' bytes, allocating a NEW slice to prevent mutation bugs
func (br *ByteReader) ReadBytes(n int) ([]byte, error) {
	if br.cursor+n > len(br.data) {
		return nil, fmt.Errorf("unexpected end of data")
	}
	res := make([]byte, n)
	copy(res, br.data[br.cursor:br.cursor+n])
	br.cursor += n
	return res, nil
}

// ReadInt32LE reads 4 bytes as a Little-Endian signed integer
func (br *ByteReader) ReadInt32LE() (int32, error) {
	b, err := br.ReadBytes(4)
	if err != nil {
		return 0, err
	}
	return int32(binary.LittleEndian.Uint32(b)), nil
}

// ReadUint32LE reads 4 bytes as a Little-Endian unsigned integer
func (br *ByteReader) ReadUint32LE() (uint32, error) {
	b, err := br.ReadBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

// ReadUint64LE reads 8 bytes as a Little-Endian unsigned integer (used for Satoshi values)
func (br *ByteReader) ReadUint64LE() (uint64, error) {
	b, err := br.ReadBytes(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

// ReadVarInt reads a Bitcoin variable length integer
func (br *ByteReader) ReadVarInt() (uint64, error) {
	b, err := br.ReadBytes(1)
	if err != nil {
		return 0, err
	}

	prefix := b[0]
	if prefix < 0xfd {
		return uint64(prefix), nil
	} else if prefix == 0xfd {
		val, err := br.ReadBytes(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.LittleEndian.Uint16(val)), nil
	} else if prefix == 0xfe {
		val, err := br.ReadBytes(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.LittleEndian.Uint32(val)), nil
	} else {
		val, err := br.ReadBytes(8)
		if err != nil {
			return 0, err
		}
		return binary.LittleEndian.Uint64(val), nil
	}
}

// ReverseBytes is a utility to flip Little-Endian arrays to Big-Endian for display
func ReverseBytes(b []byte) []byte {
	res := make([]byte, len(b))
	for i := 0; i < len(b); i++ {
		res[i] = b[len(b)-1-i]
	}
	return res
}

// Cursor returns the current read position in the ByteReader.
func (br *ByteReader) Cursor() int {
	return br.cursor
}

// writeVarInt writes a Bitcoin CompactSize integer into buf.
func writeVarInt(buf *bytes.Buffer, n uint64) {
	if n < 0xfd {
		buf.WriteByte(byte(n))
	} else if n <= 0xffff {
		buf.WriteByte(0xfd)
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, uint16(n))
		buf.Write(b)
	} else if n <= 0xffffffff {
		buf.WriteByte(0xfe)
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(n))
		buf.Write(b)
	} else {
		buf.WriteByte(0xff)
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, n)
		buf.Write(b)
	}
}

// writeUint32LE writes a 4-byte little-endian uint32 into buf.
func writeUint32LE(buf *bytes.Buffer, v uint32) {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	buf.Write(b)
}

// writeInt32LE writes a 4-byte little-endian int32 into buf.
func writeInt32LE(buf *bytes.Buffer, v int32) {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(v))
	buf.Write(b)
}

// writeUint64LE writes an 8-byte little-endian uint64 into buf.
func writeUint64LE(buf *bytes.Buffer, v uint64) {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	buf.Write(b)
}

// ComputeTxID computes the transaction ID (txid) for the transaction.
// For non-SegWit transactions, it hashes the raw bytes from startCursor.
// For SegWit transactions, it re-serializes without witness data before hashing.
func ComputeTxID(rawBlock []byte, startCursor int, tx *Transaction) string {
	var data []byte

	if !tx.IsSegwit {
		data = rawBlock[startCursor : startCursor+tx.Size]
	} else {
		// Re-serialize without the segwit marker/flag and witness fields
		var buf bytes.Buffer

		writeInt32LE(&buf, tx.Version)
		writeVarInt(&buf, uint64(len(tx.Inputs)))
		for _, inp := range tx.Inputs {
			// input.Txid is display-format (reversed); decode and re-reverse for internal order
			txidBytes, _ := hex.DecodeString(inp.Txid)
			buf.Write(ReverseBytes(txidBytes))
			writeUint32LE(&buf, inp.Vout)
			writeVarInt(&buf, uint64(len(inp.ScriptSig)))
			buf.Write(inp.ScriptSig)
			writeUint32LE(&buf, inp.Sequence)
		}
		writeVarInt(&buf, uint64(len(tx.Outputs)))
		for _, out := range tx.Outputs {
			writeUint64LE(&buf, out.Value)
			writeVarInt(&buf, uint64(len(out.ScriptPubKey)))
			buf.Write(out.ScriptPubKey)
		}
		writeUint32LE(&buf, tx.Locktime)

		data = buf.Bytes()
	}

	hash := DoubleSHA256(data)
	return hex.EncodeToString(ReverseBytes(hash))
}

// DecodeCoinbaseHeight extracts the block height from a coinbase scriptSig using BIP34 encoding.
// Returns -1 if the scriptSig is too short or malformed.
func DecodeCoinbaseHeight(scriptSig []byte) int {
	if len(scriptSig) < 2 {
		return -1
	}
	pushLen := int(scriptSig[0])
	if pushLen == 0 || pushLen > 4 || 1+pushLen > len(scriptSig) {
		return -1
	}
	heightBytes := scriptSig[1 : 1+pushLen]
	height := 0
	for i, b := range heightBytes {
		height |= int(b) << (8 * i)
	}
	return height
}

// ParseTx keeps Phase 1 (Single Transaction Mode) working perfectly
func ParseTx(hexStr string) (*Transaction, error) {
	rawBytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("invalid hex: %v", err)
	}
	br := NewByteReader(rawBytes)

	tx, err := ParseTxFromReader(br)
	if err != nil {
		return nil, err
	}

	// Phase 1 specific check: ensuring no trailing garbage in the single string
	if br.cursor != len(rawBytes) {
		return nil, fmt.Errorf("trailing garbage bytes detected: parsed %d out of %d bytes", br.cursor, len(rawBytes))
	}

	return tx, nil
}

// ParseTxFromReader is the core engine used by both Phase 1 and Phase 2
func ParseTxFromReader(br *ByteReader) (*Transaction, error) {
	// Record exactly where we started in the massive block buffer
	startCursor := br.Cursor()

	tx := &Transaction{}

	// Step A: Version
	var err error
	tx.Version, err = br.ReadInt32LE()
	if err != nil {
		return nil, err
	}

	// Step B & C: SegWit Trap & Input Count
	inCount, err := br.ReadVarInt()
	if err != nil {
		return nil, err
	}

	if inCount == 0 {
		tx.IsSegwit = true

		flag, err := br.ReadBytes(1)
		if err != nil || flag[0] != 0x01 {
			return nil, fmt.Errorf("invalid segwit flag")
		}

		// Marker (0x00) + Flag (0x01) are witness-specific bytes; include
		// them in WitnessBytes so the vbytes denominator is correct.
		tx.WitnessBytes += 2

		inCount, err = br.ReadVarInt()
		if err != nil {
			return nil, err
		}
	}

	// Step D: Parse Inputs
	for i := uint64(0); i < inCount; i++ {
		var input TxInput

		txidBytes, err := br.ReadBytes(32)
		if err != nil {
			return nil, err
		}
		input.Txid = hex.EncodeToString(ReverseBytes(txidBytes))

		input.Vout, err = br.ReadUint32LE()
		if err != nil {
			return nil, err
		}

		scriptLen, err := br.ReadVarInt()
		if err != nil {
			return nil, err
		}

		input.ScriptSig, err = br.ReadBytes(int(scriptLen))
		if err != nil {
			return nil, err
		}

		input.Sequence, err = br.ReadUint32LE()
		if err != nil {
			return nil, err
		}

		tx.Inputs = append(tx.Inputs, input)
	}

	// Step E: Parse Outputs
	outCount, err := br.ReadVarInt()
	if err != nil {
		return nil, err
	}

	for i := uint64(0); i < outCount; i++ {
		var output TxOutput

		output.Value, err = br.ReadUint64LE()
		if err != nil {
			return nil, err
		}

		scriptLen, err := br.ReadVarInt()
		if err != nil {
			return nil, err
		}

		output.ScriptPubKey, err = br.ReadBytes(int(scriptLen))
		if err != nil {
			return nil, err
		}

		tx.Outputs = append(tx.Outputs, output)
	}

	// Step F: Parse Witness Data
	if tx.IsSegwit {
		witnessStart := br.Cursor()

		for i := 0; i < len(tx.Inputs); i++ {
			itemCount, err := br.ReadVarInt()
			if err != nil {
				return nil, err
			}

			for j := uint64(0); j < itemCount; j++ {
				itemLen, err := br.ReadVarInt()
				if err != nil {
					return nil, err
				}

				itemBytes, err := br.ReadBytes(int(itemLen))
				if err != nil {
					return nil, err
				}

				tx.Inputs[i].Witness = append(tx.Inputs[i].Witness, itemBytes)
			}
		}

		witnessEnd := br.Cursor()
		tx.WitnessBytes += witnessEnd - witnessStart
	}
	// WitnessBytes stays 0 for non-SegWit transactions (zero value of int).

	// Step G: Locktime
	tx.Locktime, err = br.ReadUint32LE()
	if err != nil {
		return nil, err
	}

	// Calculate the exact size based on how far the cursor moved.
	tx.Size = br.Cursor() - startCursor

	return tx, nil
}