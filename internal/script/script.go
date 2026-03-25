package script

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"unicode/utf8"
)

// ClassifyOutputScript takes the raw ScriptPubKey bytes and returns the script_type string
func ClassifyOutputScript(script []byte) string {
	l := len(script)
	if l == 0 {
		return "unknown"
	}

	// OP_RETURN (Starts with 0x6a)
	if script[0] == 0x6a {
		return "op_return"
	}

	// P2PKH: 76 a9 14 <20 bytes> 88 ac (Length 25)
	if l == 25 && script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 && script[23] == 0x88 && script[24] == 0xac {
		return "p2pkh"
	}

	// P2SH: a9 14 <20 bytes> 87 (Length 23)
	if l == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
		return "p2sh"
	}

	// P2WPKH: 00 14 <20 bytes> (Length 22)
	if l == 22 && script[0] == 0x00 && script[1] == 0x14 {
		return "p2wpkh"
	}

	// P2WSH: 00 20 <32 bytes> (Length 34)
	if l == 34 && script[0] == 0x00 && script[1] == 0x20 {
		return "p2wsh"
	}

	// P2TR (Taproot): 51 20 <32 bytes> (Length 34)
	// 0x51 is OP_1. Taproot is SegWit Version 1.
	if l == 34 && script[0] == 0x51 && script[1] == 0x20 {
		return "p2tr"
	}

	return "unknown"
}

// OpReturnData holds the decoded payload fields required by the spec
type OpReturnData struct {
	Hex      string
	UTF8     *string
	Protocol string
}

// ParseOpReturn safely extracts pushed data from an OP_RETURN script
func ParseOpReturn(script []byte) OpReturnData {
	var payload []byte

	// Start reading AFTER the OP_RETURN byte (0x6a)
	cursor := 1

	for cursor < len(script) {
		opcode := script[cursor]
		cursor++

		var dataLen int

		if opcode >= 0x01 && opcode <= 0x4b {
			// Direct push: The opcode itself is the length
			dataLen = int(opcode)
		} else if opcode == 0x4c {
			// OP_PUSHDATA1
			if cursor >= len(script) {
				break
			}
			dataLen = int(script[cursor])
			cursor++
		} else if opcode == 0x4d {
			// OP_PUSHDATA2
			if cursor+1 >= len(script) {
				break
			}
			dataLen = int(binary.LittleEndian.Uint16(script[cursor : cursor+2]))
			cursor += 2
		} else if opcode == 0x4e {
			// OP_PUSHDATA4
			if cursor+3 >= len(script) {
				break
			}
			dataLen = int(binary.LittleEndian.Uint32(script[cursor : cursor+4]))
			cursor += 4
		} else {
			// If we hit any other opcode, just stop processing data pushes
			break
		}

		// Safety check: don't read past the end of the script
		if cursor+dataLen > len(script) {
			dataLen = len(script) - cursor
		}

		// Append this chunk of data to the total payload
		payload = append(payload, script[cursor:cursor+dataLen]...)
		cursor += dataLen
	}

	res := OpReturnData{
		Hex:      hex.EncodeToString(payload),
		Protocol: "unknown",
	}

	// Protocol Detection
	if bytes.HasPrefix(payload, []byte("omni")) {
		res.Protocol = "omni"
	} else if bytes.HasPrefix(payload, []byte{0x01, 0x09, 0xf9, 0x11, 0x02}) {
		res.Protocol = "opentimestamps"
	}

	// UTF-8 Decoding
	if len(payload) > 0 && utf8.Valid(payload) {
		str := string(payload)
		res.UTF8 = &str
	}

	return res
}

// ClassifyInputScript determines the spend type based on the prevout and input data
func ClassifyInputScript(scriptSig []byte, witness [][]byte, prevoutScript []byte) string {
	// First, see what type of lock we are unlocking
	prevType := ClassifyOutputScript(prevoutScript)

	switch prevType {
	case "p2pkh":
		return "p2pkh"
	case "p2wpkh":
		return "p2wpkh"
	case "p2wsh":
		return "p2wsh"
	case "p2tr":
		// Taproot has two spending paths depending on the witness stack
		if len(witness) == 1 {
			return "p2tr_keypath"
		} else if len(witness) > 1 {
			return "p2tr_scriptpath"
		}
		return "unknown"
	case "p2sh":
		// Check for nested SegWit inside the legacy P2SH scriptSig
		// P2SH-P2WPKH: scriptSig pushes exactly 22 bytes (0x16) starting with 0x00 0x14
		if len(scriptSig) == 23 && scriptSig[0] == 0x16 && scriptSig[1] == 0x00 && scriptSig[2] == 0x14 {
			return "p2sh-p2wpkh"
		}
		// P2SH-P2WSH: scriptSig pushes exactly 34 bytes (0x22) starting with 0x00 0x20
		if len(scriptSig) == 35 && scriptSig[0] == 0x22 && scriptSig[1] == 0x00 && scriptSig[2] == 0x20 {
			return "p2sh-p2wsh"
		}
		// The spec doesn't require legacy P2SH input classification, only the SegWit variants
		return "unknown"
	}

	return "unknown"
}