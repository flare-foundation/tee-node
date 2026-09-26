package wallets

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/ethereum/go-ethereum/crypto/secp256k1"
)

// signBTCSighash signs a 32-byte BIP-143 sighash and returns the DER signature
// a witness carries, without the sighash type byte.
//
// It signs with libsecp256k1, not with btcec. The host sits outside the
// machine's confidential-computing boundary and can watch its timing and cache
// behaviour, and btcec's signing is not constant time in the nonce: its
// scalar multiplication indexes a table by the nonce's bytes and its inversion
// is variable-time. A few nonce bits per signature, over enough signatures,
// recover the key by a lattice attack. libsecp256k1 signs in constant time. It
// is go-ethereum's cgo binding, the same library the machine already links for
// its other secp256k1 signatures; a build without cgo does not compile, rather
// than falling back to a signer that leaks.
//
// The nonce stays RFC 6979 deterministic, as the signing design requires: a
// retried batch must produce the same signatures, so that one txid has one
// witness. libsecp256k1's RFC 6979 is the standard one, so each signature is
// byte for byte what btcec would have produced, only computed differently.
//
// The signature is verified before it is returned, by btcec rather than by the
// library that made it. A deterministic nonce is what makes a fault dangerous:
// one faulty signature beside the correct one over the same sighash can give
// the key away. A signature that does not verify under its own public key is
// never released.
func signBTCSighash(priv *btcec.PrivateKey, sighash []byte) ([]byte, error) {
	if len(sighash) != 32 {
		return nil, fmt.Errorf("sighash is %d bytes, want 32", len(sighash))
	}
	seckey := priv.Key.Bytes()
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

	if err := verifyBTCSignature(priv.PubKey(), sighash, der); err != nil {
		return nil, fmt.Errorf("refusing to release a signature that does not verify: %w", err)
	}
	return der, nil
}

// verifyBTCSignature checks a DER signature over a sighash the way a Bitcoin
// node will: strict DER (BIP-66), low S, and valid under the key. btcec's
// parser tolerates bytes a node would not, so the signature must also be
// exactly its own canonical encoding.
func verifyBTCSignature(pub *btcec.PublicKey, sighash, der []byte) error {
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
