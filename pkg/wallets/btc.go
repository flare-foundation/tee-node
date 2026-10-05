package wallets

// A Bitcoin wallet stores a BIP-32 seed and signs each input with the key at
// m/87'/coin'/account/chain/index. The published key is the Base58Check
// extended public key at m/87'/coin', where the key type selects the coin. The
// levels below it are non-hardened, so the signers' published keys are enough
// to derive every address. The hardened coin level confines a leaked key to
// one network.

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

// BTCSignAlgo is ECDSA over secp256k1 on a double-SHA-256 digest. It must match
// the name registered in the contracts.
var BTCSignAlgo = utils.ToHash("sha256d-secp256k1-ecdsa")

// BTCType is the key type of a Bitcoin mainnet wallet, published at m/87'/0'
// as an xpub.
var BTCType = utils.ToHash("BTC")

// TestBTCType is the key type of a wallet on any Bitcoin test network,
// published at m/87'/1' as a tpub.
var TestBTCType = utils.ToHash("testBTC")

// BTCKeyTypes are the key types a Bitcoin wallet can have.
var BTCKeyTypes = []common.Hash{BTCType, TestBTCType}

// BTCKeyParams returns the chain parameters for a Bitcoin key type: mainnet for
// BTC and TestNet3 for testBTC. Other key types are rejected.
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

// keyTypeName returns the key type's name without its zero padding.
func keyTypeName(keyType common.Hash) string {
	return strings.TrimRight(string(keyType[:]), "\x00")
}

// btcCoinType returns the SLIP-44 coin type for the parameters: 0 for mainnet,
// 1 for test networks.
func btcCoinType(params *chaincfg.Params) uint32 {
	if params.Name == chaincfg.MainNetParams.Name {
		return 0
	}
	return 1
}

// btcParamsForVersion returns the parameters for extended public key version
// bytes: mainnet for xpub, TestNet3 for tpub.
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

// btcSeedLen is the length of a new BIP-32 seed in bytes.
const btcSeedLen = 32

// BTCPurpose is the BIP-87 purpose index.
const BTCPurpose = 87

// generateBTCMaster returns a new random BIP-32 seed.
func generateBTCMaster() ([]byte, error) {
	seed, err := hdkeychain.GenerateSeed(btcSeedLen)
	if err != nil {
		return nil, fmt.Errorf("generating BIP-32 seed: %w", err)
	}
	return seed, nil
}

// btcWalletKey derives the extended private key at m/87'/coin'.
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

// btcPublishedKey returns the wallet's published key: the Base58Check extended
// public key at m/87'/coin'.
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

// parsePublishedBTCKey parses a published key: a Base58Check extended public
// key at m/87'/coin' whose version bytes match the coin (xpub for 0', tpub for
// 1').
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

// BTCDeriveKey derives the private key at m/87'/coin'/account/chain/index. The
// coordinates must be in the non-hardened range.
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

// btcParams returns the chain parameters for the wallet's key type.
func (w *Wallet) btcParams() (*chaincfg.Params, error) {
	if w.SigningAlgo != BTCSignAlgo {
		return nil, errors.New("wallet is not a bitcoin wallet")
	}
	return BTCKeyParams(w.KeyType)
}

// btcWalletPrivateKey returns the private key at m/87'/coin'. It signs the
// wallet's protocol messages, such as backups. Bitcoin inputs are signed by
// keys below it.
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

// ErrBTCDirectBackupUnsupported is returned for a direct backup of a Bitcoin
// key. Direct restore expects a secp256k1 scalar; Bitcoin keys are backed up
// through shares.
var ErrBTCDirectBackupUnsupported = errors.New("direct backup is not supported for bitcoin keys")
