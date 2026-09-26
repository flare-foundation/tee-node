package wallets

// Bitcoin key material, which differs from every other algorithm this node
// holds in one structural way: it is HIERARCHICAL.
//
// An XRP or EVM wallet stores a single 32-byte scalar and signs with it
// directly. A Bitcoin wallet signs each transaction input with a DIFFERENT key,
// chosen by coordinates the signing envelope carries — so what is stored is a
// BIP-32 seed, and the signing key is derived on demand.
//
// The published key is the extended public key at m/87'/coin', BIP-87's
// wallet level. The coin is HARDENED and the key type names it: BTC is coin 0'
// (mainnet), testBTC coin 1' (every test network). Every level below it is a
// non-hardened step that anyone holding the published key can take:
//
//	m / 87' / coin' / account / chain / index
//
// So the n published keys are enough for the other key holders, the verifier
// and the proposer to derive every address of the wallet, and the hardened coin
// bounds a leaked key to one network: a child private key and the published key
// recover the coin level's private key, and nothing above it.
//
// A bare point could not derive anything, so the chain code travels with the
// key: what is published is the key's BIP-32 serialization in Base58Check, the
// form both wallet registries hold and every attestation repeats.

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/flare-foundation/fcc-node/pkg/utils"
)

// BTCSignAlgo is Bitcoin's signing algorithm: ECDSA over secp256k1 where the
// message is a BIP-143 sighash, which is itself a double SHA-256.
//
// The string must match what the contracts register, because a project is
// created with it and confirmKey compares the TEE's stamped value against the
// project's — a mismatch reverts SigningAlgoNotSupported at creation or
// InvalidSigningAlgo at confirmation. The registered name is "sha256d-…", set
// in chain-config for scdev/songbird/flare and by the simulation deploy.
var BTCSignAlgo = utils.ToHash("sha256d-secp256k1-ecdsa")

// BTCType is the key type of a Bitcoin MAINNET wallet: its key is published at
// m/87'/0' as an xpub.
var BTCType = utils.ToHash("BTC")

// TestBTCType is the key type of a wallet on any Bitcoin TEST network —
// testnet, signet, regtest. They share coin 1' and the tpub version, so one key
// type serves them all; which one a deployment runs is the chain's
// ISourceConfig.Network, and it matters only to address encoding, which the
// machine never produces.
var TestBTCType = utils.ToHash("testBTC")

// BTCKeyTypes are the key types a Bitcoin wallet can have.
var BTCKeyTypes = []common.Hash{BTCType, TestBTCType}

// BTCKeyParams returns the chain parameters a Bitcoin key of this type is
// derived and published under. The key type names the coin — BTC is mainnet,
// coin 0' and xpub; testBTC is every test network, coin 1' and tpub, for which
// one parameter set speaks for all. The key type arrives in KEY_GENERATE from
// the wallet's project and the machine signs it back in its key-existence
// proof, so the machine needs no network of its own. Any other key type is
// refused rather than derived under a guess.
func BTCKeyParams(keyType common.Hash) (*chaincfg.Params, error) {
	switch keyType {
	case BTCType:
		return &chaincfg.MainNetParams, nil
	case TestBTCType:
		return &chaincfg.TestNet3Params, nil
	default:
		return nil, fmt.Errorf("key type %q is not a Bitcoin key type (want BTC or testBTC)", keyTypeName(keyType))
	}
}

// keyTypeName is a key type as the contracts spell it, without its padding.
func keyTypeName(keyType common.Hash) string {
	return strings.TrimRight(string(keyType[:]), "\x00")
}

// btcCoinType is the SLIP-44 coin a key's parameters name: 0 for mainnet, 1
// for every test network.
func btcCoinType(params *chaincfg.Params) uint32 {
	if params.Name == chaincfg.MainNetParams.Name {
		return 0
	}
	return 1
}

// btcParamsForVersion is the parameter set whose extended public keys carry
// these version bytes: xpub is mainnet, tpub every test network.
func btcParamsForVersion(version []byte) (*chaincfg.Params, error) {
	switch {
	case bytes.Equal(version, chaincfg.MainNetParams.HDPublicKeyID[:]):
		return &chaincfg.MainNetParams, nil
	case bytes.Equal(version, chaincfg.TestNet3Params.HDPublicKeyID[:]):
		return &chaincfg.TestNet3Params, nil
	default:
		return nil, fmt.Errorf("extended key version %x is neither xpub nor tpub", version)
	}
}

// btcSeedLen is the entropy used for a new master key. 32 bytes sits between
// BIP-32's 16-byte minimum and 64-byte maximum and matches the strength of the
// secp256k1 keys it will derive.
const btcSeedLen = 32

// BTCPurpose is BIP-87's purpose index: multisig accounts. The published key
// is m/87'/coin', and account, chain and index are non-hardened children below
// it.
const BTCPurpose = 87

// generateBTCMaster creates a new BIP-32 master key and returns its seed.
//
// The SEED is what gets stored, not the derived master: it is the smallest
// representation that regenerates everything below it, and keeping the stored
// form minimal keeps the sealed blob simple.
func generateBTCMaster() ([]byte, error) {
	seed, err := hdkeychain.GenerateSeed(btcSeedLen)
	if err != nil {
		return nil, fmt.Errorf("generating BIP-32 seed: %w", err)
	}
	return seed, nil
}

// btcWalletKey derives m/87'/coin' from the stored seed: the level that is
// published, and the one every address hangs beneath.
func btcWalletKey(seed []byte, params *chaincfg.Params) (*hdkeychain.ExtendedKey, error) {
	master, err := hdkeychain.NewMaster(seed, params)
	if err != nil {
		return nil, fmt.Errorf("deriving master key: %w", err)
	}
	purpose, err := master.Derive(hdkeychain.HardenedKeyStart + BTCPurpose)
	if err != nil {
		return nil, fmt.Errorf("deriving purpose %d': %w", BTCPurpose, err)
	}
	coin, err := purpose.Derive(hdkeychain.HardenedKeyStart + btcCoinType(params))
	if err != nil {
		return nil, fmt.Errorf("deriving coin type %d': %w", btcCoinType(params), err)
	}
	return coin, nil
}

// btcPublishedKey is the extended PUBLIC key at m/87'/coin' in Base58Check,
// the material that goes on chain in KeyExistence.publicKey.
//
// It is neutered deliberately and not as a formality: this value is published,
// and an extended PRIVATE key would hand every derived key to anyone reading
// the chain.
func btcPublishedKey(seed []byte, params *chaincfg.Params) (string, error) {
	k, err := btcWalletKey(seed, params)
	if err != nil {
		return "", err
	}
	pub, err := k.Neuter()
	if err != nil {
		return "", fmt.Errorf("neutering wallet key: %w", err)
	}
	return pub.String(), nil
}

// parsePublishedBTCKey reads a key in the form a machine publishes: an
// extended public key in Base58Check at m/87'/coin', its version bytes those
// of its coin (xpub under 0', tpub under 1').
//
// Published keys reach the machine from outside — in a backup being checked,
// or a signature to verify — so each is held to that form. A key that fails is
// not a wallet key, and using it would only check signatures against the wrong
// key.
func parsePublishedBTCKey(b []byte) (*hdkeychain.ExtendedKey, error) {
	k, err := hdkeychain.NewKeyFromString(string(b))
	if err != nil {
		return nil, fmt.Errorf("not an extended key in Base58Check: %w", err)
	}
	if k.IsPrivate() {
		return nil, errors.New("extended key is private, not public")
	}
	params, err := btcParamsForVersion(k.Version())
	if err != nil {
		return nil, err
	}
	coin := btcCoinType(params)
	if k.Depth() != 2 || k.ChildIndex() != hdkeychain.HardenedKeyStart+coin {
		return nil, fmt.Errorf("extended key is not published at m/%d'/%d'", BTCPurpose, coin)
	}
	return k, nil
}

// BTCDeriveKey returns the private key for one address: account, chain
// (0 external / 1 internal), then index, all non-hardened below m/87'/coin'.
//
// The coordinates come from the envelope, so they are untrusted input; the
// bounds below keep a malformed envelope from steering derivation into the
// hardened range, where the meaning of the path silently changes and the key
// no longer matches what the published key derives.
func BTCDeriveKey(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32) (*hdkeychain.ExtendedKey, error) {
	if account >= hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("account index %d is in the hardened range", account)
	}
	if index >= hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("address index %d is in the hardened range", index)
	}
	if chain > 1 {
		return nil, fmt.Errorf("chain %d is not 0 (external) or 1 (internal)", chain)
	}
	k, err := btcWalletKey(seed, params)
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

// btcParams is the chain parameters this wallet's key lives under, which its
// key type names.
func (w *Wallet) btcParams() (*chaincfg.Params, error) {
	if w.SigningAlgo != BTCSignAlgo {
		return nil, errors.New("wallet is not a bitcoin wallet")
	}
	return BTCKeyParams(w.KeyType)
}

// btcWalletPrivateKey is the private key at m/87'/coin', the key whose public
// half is published. It signs the wallet's own protocol messages, such as its
// backups, and nothing on Bitcoin: every transaction input is signed by a key
// below it, so none of its signatures can be taken for a Bitcoin signature.
func btcWalletPrivateKey(seed []byte, params *chaincfg.Params) (*ecdsa.PrivateKey, error) {
	k, err := btcWalletKey(seed, params)
	if err != nil {
		return nil, err
	}
	priv, err := k.ECPrivKey()
	if err != nil {
		return nil, fmt.Errorf("extracting private key: %w", err)
	}
	return crypto.ToECDSA(priv.Serialize())
}

// IsBTC reports whether the algorithm is the Bitcoin one.
func IsBTC(signingAlgo common.Hash) bool { return signingAlgo == BTCSignAlgo }

// ErrBTCDirectBackupUnsupported is returned when a direct backup is asked to
// handle Bitcoin key material.
//
// A direct backup is restored as a secp256k1 scalar whose point must match the
// backup's public key. A Bitcoin key is a BIP-32 seed published as an extended
// key, so that restore could never succeed, and this fails CLOSED at the source
// rather than producing a backup nothing can restore. Bitcoin keys are backed
// up through shares.
var ErrBTCDirectBackupUnsupported = errors.New("direct backup is not supported for bitcoin keys")
