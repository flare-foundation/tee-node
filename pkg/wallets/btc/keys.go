// Package btc implements Bitcoin wallet keys and signing.
//
// A Bitcoin wallet stores a BIP-32 seed and signs each input with the key at
// m/87'/coin'/account/chain/index. The published key is the 78-byte BIP-32
// serialization of the extended public key at m/87'/coin', the form the chain
// carries, where the chain parameters select the coin: 0' for mainnet, 1' for
// test networks. The levels below it are
// non-hardened, so the signers' published keys are enough to derive every
// address. The hardened coin level confines a leaked key to one network.
package btc

import (
	"bytes"
	"crypto/ecdsa"
	"fmt"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/flare-foundation/go-flare-common/pkg/btc/account"
)

// Purpose is the BIP-87 purpose index.
const Purpose = 87

// seedLen is the length of a new BIP-32 seed in bytes.
const seedLen = 32

// GenerateSeed returns a new random BIP-32 seed.
func GenerateSeed() ([]byte, error) {
	seed, err := hdkeychain.GenerateSeed(seedLen)
	if err != nil {
		return nil, fmt.Errorf("generating BIP-32 seed: %w", err)
	}
	return seed, nil
}

// PubKey returns the wallet's published key: the 78-byte BIP-32
// serialization of the extended public key at m/87'/coin'
// (account.SerializedXpubLen).
func PubKey(seed []byte, params *chaincfg.Params) ([]byte, error) {
	coinType, err := account.CoinTypeFor(params)
	if err != nil {
		return nil, err
	}
	master, err := newMaster(seed)
	if err != nil {
		return nil, fmt.Errorf("deriving master key: %w", err)
	}
	defer master.zero()
	purpose, err := master.child(hdkeychain.HardenedKeyStart + Purpose)
	if err != nil {
		return nil, fmt.Errorf("deriving purpose %d': %w", Purpose, err)
	}
	defer purpose.zero()
	coinIndex := hdkeychain.HardenedKeyStart + coinType
	coin, err := purpose.child(coinIndex)
	if err != nil {
		return nil, fmt.Errorf("deriving coin type %d': %w", coinType, err)
	}
	defer coin.zero()

	purposePub, err := publicKey(&purpose.key)
	if err != nil {
		return nil, err
	}
	coinPub, err := publicKey(&coin.key)
	if err != nil {
		return nil, err
	}
	parentFP := btcutil.Hash160(purposePub)[:4]
	pub := hdkeychain.NewExtendedKey(params.HDPublicKeyID[:], coinPub, bytes.Clone(coin.chainCode[:]), parentFP, 2, coinIndex, false)
	return account.SerializeXpub(pub)
}

// CheckPubKey checks that b is a published key: the 78-byte serialization of
// an extended public key at m/87'/coin' whose version bytes match the coin.
func CheckPubKey(b []byte) error {
	_, err := parseExtendedPublicKey(b)
	return err
}

// parseExtendedPublicKey parses a published key: the 78-byte serialization of
// an extended public key at m/87'/coin' whose version bytes match the coin
// (xpub for 0', tpub for 1').
func parseExtendedPublicKey(b []byte) (*hdkeychain.ExtendedKey, error) {
	k, err := account.ParseSerializedXpub(b)
	if err != nil {
		return nil, fmt.Errorf("not a serialized extended public key: %w", err)
	}
	if k.Depth() != 2 || k.ChildIndex() < hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("extended key is not published at m/%d'/coin'", Purpose)
	}
	coin := k.ChildIndex() - hdkeychain.HardenedKeyStart
	params, err := account.KeyParamsForCoinType(coin)
	if err != nil {
		return nil, err
	}
	if !account.HasPublicVersion(k, params) {
		return nil, fmt.Errorf("extended key version %x does not match coin %d'", k.Version(), coin)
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
	sig, err := sign(&k.key, pub, sighash)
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

// PrivateKey returns the 32-byte private key at m/87'/coin', whose public key
// is the published key. It signs the wallet's protocol messages, such as
// backups; Bitcoin inputs are signed by keys below it. The caller clears the
// returned bytes.
func PrivateKey(seed []byte, params *chaincfg.Params) ([]byte, error) {
	k, err := walletKey(seed, params)
	if err != nil {
		return nil, err
	}
	defer k.zero()
	sk := make([]byte, 32)
	k.key.PutBytesUnchecked(sk)
	return sk, nil
}

// ParsePubKey parses a published key and returns its public key.
func ParsePubKey(b []byte) (*ecdsa.PublicKey, error) {
	k, err := parseExtendedPublicKey(b)
	if err != nil {
		return nil, err
	}
	pub, err := k.ECPubKey()
	if err != nil {
		return nil, fmt.Errorf("extracting public key: %w", err)
	}
	return pub.ToECDSA(), nil
}
