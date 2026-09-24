package wallets

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-node/pkg/types"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	"github.com/flare-foundation/fcc-node/pkg/wallets/vrf"
	"github.com/flare-foundation/go-flare-common/pkg/xrpl/hash"
)

type Signer interface {
	Sign([]byte) ([]byte, error)
}

// signSHA512HalfSecp256k1ECDSA hashes the message using (XRPL's) SHA512Half and returns the recoverable ECDSA signature of the digest.
// It uses the curve Secp256k1.
// The signature has format [R || S || V] where V is 0 or 1, and R and S have 32 bytes each.
func signSHA512HalfSecp256k1ECDSA(privateKey *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	hash := hash.Sha512Half(msg)
	signature, err := crypto.Sign(hash, privateKey)
	if err != nil {
		return nil, err
	}
	return signature, nil
}

// signKeccak256Secp256k1ECDSA hashes the message using Keccak256 and returns the recoverable ECDSA signature of the digest.
// It uses the curve Secp256k1.
// The signature has format [R || S || V] where V is 0 or 1, and R and S have 32 bytes each.
func signKeccak256Secp256k1ECDSA(privateKey *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	hash := crypto.Keccak256(msg)
	signature, err := crypto.Sign(hash, privateKey)
	if err != nil {
		return nil, err
	}
	return signature, nil
}

func signVRF(privateKey *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	signature, err := vrf.VerifiableRandomness(privateKey, msg)
	if err != nil {
		return nil, err
	}

	return json.Marshal(signature)
}

func verifySHA512HalfSecp256k1ECDSA(msg, signature, publicKey []byte) error {
	pk, err := types.ParsePubKeyBytes(publicKey)
	if err != nil {
		return err
	}
	if err := utils.CheckCanonicalSignature(signature); err != nil {
		return err
	}
	msgHash := hash.Sha512Half(msg)
	recovered, err := crypto.SigToPub(msgHash, signature)
	if err != nil {
		return err
	}
	if recovered == nil {
		return errors.New("signature verification failed: could not recover public key")
	}
	if crypto.PubkeyToAddress(*recovered) != crypto.PubkeyToAddress(*pk) {
		return errors.New("signature verification failed: signer mismatch")
	}
	return nil
}

func verifyKeccak256Secp256k1ECDSA(msg, signature, publicKey []byte) error {
	pk, err := types.ParsePubKeyBytes(publicKey)
	if err != nil {
		return err
	}
	if err := utils.CheckCanonicalSignature(signature); err != nil {
		return err
	}
	msgHash := crypto.Keccak256(msg)
	recovered, err := crypto.SigToPub(msgHash, signature)
	if err != nil {
		return err
	}
	if recovered == nil {
		return errors.New("signature verification failed: could not recover public key")
	}
	if crypto.PubkeyToAddress(*recovered) != crypto.PubkeyToAddress(*pk) {
		return errors.New("signature verification failed: signer mismatch")
	}
	return nil
}

func verifyVRF(msg, signature, publicKey []byte) error {
	pk, err := types.ParsePubKeyBytes(publicKey)
	if err != nil {
		return err
	}
	var proof vrf.Proof
	if err := json.Unmarshal(signature, &proof); err != nil {
		return err
	}
	return vrf.VerifyRandomness(&proof, pk, msg)
}

// signSHA256dSecp256k1ECDSA signs the double SHA-256 of msg, in the same
// recoverable [R || S || V] form as the other algorithms.
func signSHA256dSecp256k1ECDSA(privateKey *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	return crypto.Sign(chainhash.DoubleHashB(msg), privateKey)
}

// verifySHA256dSecp256k1ECDSA checks a signature over the double SHA-256 of msg
// against the key a published Bitcoin extended key holds.
func verifySHA256dSecp256k1ECDSA(msg, signature, publicKey []byte) error {
	k, err := parsePublishedBTCKey(publicKey)
	if err != nil {
		return err
	}
	pub, err := k.ECPubKey()
	if err != nil {
		return fmt.Errorf("extracting public key: %w", err)
	}
	if err := utils.CheckCanonicalSignature(signature); err != nil {
		return err
	}
	recovered, err := crypto.SigToPub(chainhash.DoubleHashB(msg), signature)
	if err != nil {
		return err
	}
	if recovered == nil {
		return errors.New("signature verification failed: could not recover public key")
	}
	if crypto.PubkeyToAddress(*recovered) != crypto.PubkeyToAddress(*pub.ToECDSA()) {
		return errors.New("signature verification failed: signer mismatch")
	}
	return nil
}
