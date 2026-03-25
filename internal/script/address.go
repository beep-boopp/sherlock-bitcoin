package script

import (
	// RESEARCH/LIBRARY USAGE:
	// As per the README allowance for open-source libraries, we are utilizing the standard
	// btcsuite utility packages strictly for the complex Base58Check (Legacy) and
	// Bech32/Bech32m (SegWit/Taproot) polynomial encodings (BIP 173 and BIP 350).
	// The extraction of the witness programs and script classification logic remains fully custom.
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/bech32"
)

// DeriveAddress takes the classified script type and the raw script bytes to generate the human-readable address.
func DeriveAddress(scriptType string, script []byte) *string {
	var addr string

	switch scriptType {
	case "p2pkh":
		// Script format: 76 a9 14 <20-byte-hash> 88 ac
		// We extract the 20 bytes starting at index 3
		if len(script) != 25 {
			return nil
		}
		pubKeyHash := script[3:23]
		// Base58Check with version byte 0x00 for Mainnet P2PKH (starts with '1')
		addr = base58.CheckEncode(pubKeyHash, 0x00)

	case "p2sh":
		// Script format: a9 14 <20-byte-hash> 87
		if len(script) != 23 {
			return nil
		}
		scriptHash := script[2:22]
		// Base58Check with version byte 0x05 for Mainnet P2SH (starts with '3')
		addr = base58.CheckEncode(scriptHash, 0x05)

	case "p2wpkh", "p2wsh":
		// Script format: 00 14 <20-byte-hash> OR 00 20 <32-byte-hash>
		// The witness program is everything after the first 2 bytes
		if len(script) < 4 {
			return nil
		}
		witnessProg := script[2:]
		// SegWit v0 uses standard Bech32
		converted, err := bech32.ConvertBits(witnessProg, 8, 5, true)
		if err != nil {
			return nil
		}
		// Version is 0. Combine it with the converted bits.
		data := append([]byte{0x00}, converted...)
		addr, _ = bech32.Encode("bc", data)

	case "p2tr":
		// Script format: 51 20 <32-byte-hash>
		if len(script) != 34 {
			return nil
		}
		witnessProg := script[2:]
		// SegWit v1 (Taproot) uses Bech32m
		converted, err := bech32.ConvertBits(witnessProg, 8, 5, true)
		if err != nil {
			return nil
		}
		// Version is 1 (0x01 for Taproot)
		data := append([]byte{0x01}, converted...)
		addr, _ = bech32.EncodeM("bc", data)

	default:
		// op_return and unknown scripts do not have addresses
		return nil
	}

	return &addr
}