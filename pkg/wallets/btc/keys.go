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

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/secp256k1"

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

// PublishedKey returns the wallet's published key: the Base58Check extended
// public key at m/87'/coin'.
func PublishedKey(seed []byte, params *chaincfg.Params) (string, error) {
	master, err := newMaster(seed)
	if err != nil {
		return "", fmt.Errorf("deriving master key: %w", err)
	}
	defer master.zero()
	purpose, err := master.child(hdkeychain.HardenedKeyStart + Purpose)
	if err != nil {
		return "", fmt.Errorf("deriving purpose %d': %w", Purpose, err)
	}
	defer purpose.zero()
	coinIndex := hdkeychain.HardenedKeyStart + coinType(params)
	coin, err := purpose.child(coinIndex)
	if err != nil {
		return "", fmt.Errorf("deriving coin type %d': %w", coinType(params), err)
	}
	defer coin.zero()

	purposePub, err := publicKey(&purpose.key)
	if err != nil {
		return "", err
	}
	coinPub, err := publicKey(&coin.key)
	if err != nil {
		return "", err
	}
	parentFP := btcutil.Hash160(purposePub)[:4]
	pub := hdkeychain.NewExtendedKey(params.HDPublicKeyID[:], coinPub, bytes.Clone(coin.chainCode[:]), parentFP, 2, coinIndex, false)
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

// SignInput signs a BIP-143 sighash, without further hashing, with the key at
// the given coordinates below m/87'/coin'.
func SignInput(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32, sighash []byte) ([]byte, error) {
	sig, _, err := signInput(seed, params, account, chain, index, sighash)
	return sig, err
}

// signInput signs a BIP-143 sighash like SignInput and also returns the
// compressed public key of the signing key.
func signInput(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32, sighash []byte) ([]byte, []byte, error) {
	if len(sighash) != 32 {
		return nil, nil, fmt.Errorf("sighash is %d bytes, want 32", len(sighash))
	}
	k, err := deriveKey(seed, params, account, chain, index)
	if err != nil {
		return nil, nil, err
	}
	defer k.zero()
	pub, err := publicKey(&k.key)
	if err != nil {
		return nil, nil, err
	}
	sig, err := signSighash(&k.key, pub, sighash)
	if err != nil {
		return nil, nil, err
	}
	return sig, pub, nil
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

// SignMessage signs the double SHA-256 of msg with the key at m/87'/coin', as
// a recoverable [R || S || V] signature. It signs the wallet's protocol
// messages, such as backups; Bitcoin inputs are signed by keys below it.
func SignMessage(seed []byte, params *chaincfg.Params, msg []byte) ([]byte, error) {
	k, err := walletKey(seed, params)
	if err != nil {
		return nil, err
	}
	defer k.zero()
	var seckey [32]byte
	k.key.PutBytes(&seckey)
	defer clear(seckey[:])
	return secp256k1.Sign(chainhash.DoubleHashB(msg), seckey[:])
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
