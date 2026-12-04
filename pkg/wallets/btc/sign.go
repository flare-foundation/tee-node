package btc

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/ethereum/go-ethereum/crypto/secp256k1"
)

// signInput signs a BIP-143 sighash, without further hashing, with an input's
// key, derived by deriveKey, and returns the signature and the key's
// compressed public key.
func signInput(k *extendedPrivateKey, sighash []byte) ([]byte, []byte, error) {
	pub, err := publicKey(&k.key)
	if err != nil {
		return nil, nil, err
	}
	sig, err := sign(&k.key, pub, sighash)
	if err != nil {
		return nil, nil, err
	}
	return sig, pub, nil
}

// sign signs a 32-byte BIP-143 sighash and returns the DER signature
// without the sighash type byte. It signs with libsecp256k1, which is constant
// time, since btcec's signing leaks the nonce through timing. The nonce is
// RFC 6979, so a retried proposal signs identically. The signature is verified
// with btcec before it is returned, since a faulty signature with a
// deterministic nonce can leak the key. pub is the key's compressed public key.
func sign(key *btcec.ModNScalar, pub, sighash []byte) ([]byte, error) {
	if len(sighash) != 32 {
		return nil, fmt.Errorf("sighash is %d bytes, want 32", len(sighash))
	}
	var seckey [32]byte
	key.PutBytes(&seckey)
	defer clear(seckey[:])

	compact, err := secp256k1.Sign(sighash, seckey[:])
	if err != nil {
		return nil, fmt.Errorf("signing the sighash: %w", err)
	}
	var r, s btcec.ModNScalar
	if overflow := r.SetByteSlice(compact[:32]); overflow {
		return nil, errors.New("signature R overflows the group order")
	}
	if overflow := s.SetByteSlice(compact[32:64]); overflow {
		return nil, errors.New("signature S overflows the group order")
	}
	der := btcecdsa.NewSignature(&r, &s).Serialize()

	pk, err := btcec.ParsePubKey(pub)
	if err != nil {
		return nil, fmt.Errorf("parsing the signing key: %w", err)
	}
	if err := verifySignature(pk, sighash, der); err != nil {
		return nil, fmt.Errorf("refusing to release a signature that does not verify: %w", err)
	}
	return der, nil
}

// verifySignature checks a signature as a Bitcoin node would: strict DER
// (BIP-66), low S and valid under the key.
func verifySignature(pub *btcec.PublicKey, sighash, der []byte) error {
	sig, err := btcecdsa.ParseDERSignature(der)
	if err != nil {
		return fmt.Errorf("signature is not strict DER: %w", err)
	}
	s := sig.S()
	if s.IsOverHalfOrder() {
		return errors.New("signature has a high S")
	}
	if !bytes.Equal(sig.Serialize(), der) {
		return errors.New("signature is not strict DER: it is not its own canonical encoding")
	}
	if !sig.Verify(sighash, pub) {
		return errors.New("signature does not verify under the input's key")
	}
	return nil
}
