// Package btc implements Bitcoin wallet keys and signing.
//
// A Bitcoin wallet stores a BIP-32 seed and signs each input with the key at
// m/87'/coin'/account/chain/index. The published key is the Base58Check
// extended public key at m/87'/coin', where the chain parameters select the
// coin: 0' for mainnet, 1' for test networks. The levels below it are
// non-hardened, so the signers' published keys are enough to derive every
// address. The hardened coin level confines a leaked key to one network.
package btc

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/flare-foundation/fcc-node/pkg/utils"
)

// Purpose is the BIP-87 purpose index.
const Purpose = 87

// seedLen is the length of a new BIP-32 seed in bytes.
const seedLen = 32

// ErrDirectBackupUnsupported is returned for a direct backup of a Bitcoin key.
// Direct restore expects a secp256k1 scalar; Bitcoin keys are backed up through
// shares.
var ErrDirectBackupUnsupported = errors.New("direct backup is not supported for bitcoin keys")

// coinType returns the SLIP-44 coin type for the parameters: 0 for mainnet, 1
// for test networks.
func coinType(params *chaincfg.Params) uint32 {
	if params.Name == chaincfg.MainNetParams.Name {
		return 0
	}
	return 1
}

// paramsForVersion returns the parameters for extended public key version
// bytes: mainnet for xpub, TestNet3 for tpub.
func paramsForVersion(version []byte) (*chaincfg.Params, error) {
	switch {
	case bytes.Equal(version, chaincfg.MainNetParams.HDPublicKeyID[:]):
		return &chaincfg.MainNetParams, nil
	case bytes.Equal(version, chaincfg.TestNet3Params.HDPublicKeyID[:]):
		return &chaincfg.TestNet3Params, nil
	default:
		return nil, fmt.Errorf("extended key version %x is neither xpub nor tpub", version)
	}
}

// GenerateSeed returns a new random BIP-32 seed.
func GenerateSeed() ([]byte, error) {
	seed, err := hdkeychain.GenerateSeed(seedLen)
	if err != nil {
		return nil, fmt.Errorf("generating BIP-32 seed: %w", err)
	}
	return seed, nil
}

// walletKey derives the extended private key at m/87'/coin'.
func walletKey(seed []byte, params *chaincfg.Params) (*hdkeychain.ExtendedKey, error) {
	master, err := hdkeychain.NewMaster(seed, params)
	if err != nil {
		return nil, fmt.Errorf("deriving master key: %w", err)
	}
	purpose, err := master.Derive(hdkeychain.HardenedKeyStart + Purpose)
	if err != nil {
		return nil, fmt.Errorf("deriving purpose %d': %w", Purpose, err)
	}
	coin, err := purpose.Derive(hdkeychain.HardenedKeyStart + coinType(params))
	if err != nil {
		return nil, fmt.Errorf("deriving coin type %d': %w", coinType(params), err)
	}
	return coin, nil
}

// PublishedKey returns the wallet's published key: the Base58Check extended
// public key at m/87'/coin'.
func PublishedKey(seed []byte, params *chaincfg.Params) (string, error) {
	k, err := walletKey(seed, params)
	if err != nil {
		return "", err
	}
	pub, err := k.Neuter()
	if err != nil {
		return "", fmt.Errorf("neutering wallet key: %w", err)
	}
	return pub.String(), nil
}

// CheckPublishedKey checks that b is a published key: a Base58Check extended
// public key at m/87'/coin' whose version bytes match the coin.
func CheckPublishedKey(b []byte) error {
	_, err := parsePublishedKey(b)
	return err
}

// parsePublishedKey parses a published key: a Base58Check extended public key
// at m/87'/coin' whose version bytes match the coin (xpub for 0', tpub for 1').
func parsePublishedKey(b []byte) (*hdkeychain.ExtendedKey, error) {
	k, err := hdkeychain.NewKeyFromString(string(b))
	if err != nil {
		return nil, fmt.Errorf("not an extended key in Base58Check: %w", err)
	}
	if k.IsPrivate() {
		return nil, errors.New("extended key is private, not public")
	}
	params, err := paramsForVersion(k.Version())
	if err != nil {
		return nil, err
	}
	coin := coinType(params)
	if k.Depth() != 2 || k.ChildIndex() != hdkeychain.HardenedKeyStart+coin {
		return nil, fmt.Errorf("extended key is not published at m/%d'/%d'", Purpose, coin)
	}
	return k, nil
}

// DeriveKey derives the private key at m/87'/coin'/account/chain/index. The
// coordinates must be in the non-hardened range.
func DeriveKey(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32) (*hdkeychain.ExtendedKey, error) {
	if account >= hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("account index %d is in the hardened range", account)
	}
	if index >= hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("address index %d is in the hardened range", index)
	}
	if chain > 1 {
		return nil, fmt.Errorf("chain %d is not 0 (external) or 1 (internal)", chain)
	}
	k, err := walletKey(seed, params)
	if err != nil {
		return nil, err
	}
	for _, step := range []struct {
		name  string
		index uint32
	}{
		{"account", account},
		{"chain", uint32(chain)},
		{"index", index},
	} {
		if k, err = k.Derive(step.index); err != nil {
			return nil, fmt.Errorf("deriving %s %d: %w", step.name, step.index, err)
		}
	}
	return k, nil
}

// SignInput signs a BIP-143 sighash, without further hashing, with the key at
// the given coordinates below m/87'/coin'.
func SignInput(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32, sighash []byte) ([]byte, error) {
	if len(sighash) != 32 {
		return nil, fmt.Errorf("sighash is %d bytes, want 32", len(sighash))
	}
	key, err := DeriveKey(seed, params, account, chain, index)
	if err != nil {
		return nil, err
	}
	priv, err := key.ECPrivKey()
	if err != nil {
		return nil, fmt.Errorf("extracting private key: %w", err)
	}
	return signSighash(priv, sighash)
}

// InputPubKey returns the compressed public key at the given coordinates below
// m/87'/coin'.
func InputPubKey(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32) ([]byte, error) {
	key, err := DeriveKey(seed, params, account, chain, index)
	if err != nil {
		return nil, err
	}
	pub, err := key.ECPubKey()
	if err != nil {
		return nil, fmt.Errorf("extracting public key: %w", err)
	}
	return pub.SerializeCompressed(), nil
}

// SignMessage signs the double SHA-256 of msg with the key at m/87'/coin', as
// a recoverable [R || S || V] signature. It signs the wallet's protocol
// messages, such as backups; Bitcoin inputs are signed by keys below it.
func SignMessage(seed []byte, params *chaincfg.Params, msg []byte) ([]byte, error) {
	k, err := walletKey(seed, params)
	if err != nil {
		return nil, err
	}
	priv, err := k.ECPrivKey()
	if err != nil {
		return nil, fmt.Errorf("extracting private key: %w", err)
	}
	prv, err := crypto.ToECDSA(priv.Serialize())
	if err != nil {
		return nil, err
	}
	return crypto.Sign(chainhash.DoubleHashB(msg), prv)
}

// VerifyMessage verifies a SignMessage signature over msg against a published
// key.
func VerifyMessage(msg, signature, publishedKey []byte) error {
	k, err := parsePublishedKey(publishedKey)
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
