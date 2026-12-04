package btc

import "github.com/btcsuite/btcd/chaincfg"

// SignInput signs a BIP-143 sighash, without further hashing, with the key at
// the given coordinates below m/87'/coin'.
func SignInput(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32, sighash []byte) ([]byte, error) {
	k, err := deriveKey(seed, params, account, chain, index)
	if err != nil {
		return nil, err
	}
	defer k.zero()
	sig, _, err := signInput(&k, sighash)
	return sig, err
}

// InputPubKey returns the compressed public key at the given coordinates below
// m/87'/coin'.
func InputPubKey(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32) ([]byte, error) {
	k, err := deriveKey(seed, params, account, chain, index)
	if err != nil {
		return nil, err
	}
	defer k.zero()
	return publicKey(&k.key)
}
