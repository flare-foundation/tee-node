package wallets

// Bitcoin key material, which differs from every other algorithm this node
// holds in one structural way: it is HIERARCHICAL.
//
// An XRP or EVM wallet stores a single 32-byte scalar and signs with it
// directly. A Bitcoin wallet must sign with a DIFFERENT key per transaction
// input, chosen by a derivation path the proposal carries — so what is stored
// is a BIP-32 master key, and the signing key is derived on demand.
//
// That also changes what goes on chain. The other algorithms publish a public
// point, which is enough to verify their signatures. A k-of-n P2WSH address is
// derived from the n participants' EXTENDED public keys, so a bare point is not
// enough: the chain code must travel too, or no one can derive the wallet's
// addresses. KeyExistence.publicKey is `bytes`, so the serialized xpub fits
// with no contract change.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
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

// BTCType is the key type for Bitcoin wallets.
var BTCType = utils.ToHash("BTC")

// btcSeedLen is the entropy used for a new master key. 32 bytes sits between
// BIP-32's 16-byte minimum and 64-byte maximum and matches the strength of the
// secp256k1 keys it will derive.
const btcSeedLen = 32

// BTCPurpose is BIP-87's purpose index: multisig accounts. The wallet-level
// key published on chain is m/87'/coin', and the account index below it is a
// NON-HARDENED child, so one published parent serves every account.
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

// BTCNetworkEnvVar names the network Bitcoin keys are generated for.
//
// It is deliberately node configuration rather than part of the KEY_GENERATE
// payload: which Bitcoin network a machine serves is a deployment property,
// and the instruction carries no field for it.
const BTCNetworkEnvVar = "BTC_NETWORK"

// btcInitialSettings seeds a new Bitcoin key's settings with its network.
//
// Only the network, not a full binding: at generation time the other machines'
// keys are not confirmed yet, so the k-of-n binding cannot exist. btcNetwork
// reads either form, and the binding provisioned later replaces this with the
// same value.
//
// An unset variable means mainnet, matching BTCNetParams.
func btcInitialSettings(signingAlgo common.Hash) hexutil.Bytes {
	// EMPTY, always — including for Bitcoin.
	//
	// `WalletKeyManagerFacet.confirmKey` requires
	// `settingsVersion == 0 && settings.length == 0`, and the TEE signature
	// covers the settings, so a key generated with a network in them can never
	// be confirmed on chain: the caller cannot blank the field without
	// invalidating the signature it is presenting.
	//
	// The network is still needed at generation time — an xpub's version bytes
	// depend on it — so it now comes from BTCNetworkEnvVar instead, which is a
	// deployment property the machine already reads. See btcNetwork.
	return make(hexutil.Bytes, 0)
}

// BTCNetParams resolves the chain parameters a Bitcoin wallet derives against.
//
// The network is part of the key's identity, not a formatting detail: xpub and
// tpub carry different version bytes, so the same seed publishes different
// extended keys on mainnet and testnet, and an address derived under the wrong
// parameters is simply a different address.
func BTCNetParams(network string) (*chaincfg.Params, error) {
	switch network {
	case "mainnet", "":
		return &chaincfg.MainNetParams, nil
	case "testnet3", "testnet":
		return &chaincfg.TestNet3Params, nil
	case "signet":
		return &chaincfg.SigNetParams, nil
	case "regtest":
		return &chaincfg.RegressionNetParams, nil
	default:
		return nil, fmt.Errorf("unknown bitcoin network %q", network)
	}
}

// btcCoinType is BIP-44's coin index: 0 for mainnet, 1 for every test network.
func btcCoinType(params *chaincfg.Params) uint32 {
	if params.Name == chaincfg.MainNetParams.Name {
		return 0
	}
	return 1
}

// btcWalletKey derives the wallet-level key m/87'/coin' from the stored seed.
// This is the level published on chain, and the level every account and address
// hangs beneath.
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
		return nil, fmt.Errorf("deriving coin type: %w", err)
	}
	return coin, nil
}

// btcXpub is the serialized wallet-level extended PUBLIC key, the material that
// goes on chain in KeyExistence.publicKey.
//
// It is neutered deliberately and not as a formality: this value is published,
// and an extended PRIVATE key would hand every derived key to anyone reading
// the chain.
func btcXpub(seed []byte, params *chaincfg.Params) (string, error) {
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

// BTCDeriveKey returns the private key for one address: account (non-hardened),
// then chain (0 external / 1 internal), then index.
//
// The path comes from the proposal, so it is untrusted input; the bounds below
// keep a malformed proposal from steering derivation into the hardened range,
// where the meaning of the path silently changes.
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
	walletKey, err := btcWalletKey(seed, params)
	if err != nil {
		return nil, err
	}
	acct, err := walletKey.Derive(account)
	if err != nil {
		return nil, fmt.Errorf("deriving account %d: %w", account, err)
	}
	ch, err := acct.Derive(uint32(chain))
	if err != nil {
		return nil, fmt.Errorf("deriving chain %d: %w", chain, err)
	}
	leaf, err := ch.Derive(index)
	if err != nil {
		return nil, fmt.Errorf("deriving index %d: %w", index, err)
	}
	return leaf, nil
}

// btcNetwork is the network this wallet derives against, carried in the
// wallet's own settings.
//
// It is per-wallet rather than per-node because a key's identity includes the
// network it was published under: the same seed yields a different xpub, and
// therefore different addresses, on mainnet and on regtest. An unset value
// means mainnet, so a misconfigured test wallet derives addresses that no test
// network will recognise rather than silently producing mainnet-looking ones.
func (w *Wallet) btcNetwork() string {
	if len(w.Settings) == 0 {
		// Before a binding exists a key carries no settings — it cannot, or
		// confirmKey would reject it — so the network comes from the machine's
		// configuration. This is the one window in which the network is a
		// property of the HOST rather than of the wallet; once the binding is
		// provisioned the settings below carry it per wallet again.
		//
		// An unset variable still means mainnet, so a misconfigured test
		// machine derives addresses no test network recognises rather than
		// silently producing mainnet-looking ones.
		return os.Getenv(BTCNetworkEnvVar)
	}
	// Two forms, because the network is needed EARLIER than the full binding
	// exists. An xpub's version bytes depend on the network, and the xpub is
	// published at key generation — before the other machines' keys are
	// confirmed and before the k-of-n binding can be assembled. So the network
	// is seeded as a plain string first, and the binding that later replaces
	// it carries the same value.
	var b BTCBinding
	if err := json.Unmarshal(w.Settings, &b); err == nil && b.Network != "" {
		return b.Network
	}
	return string(w.Settings)
}

// IsBTC reports whether the algorithm is the Bitcoin one.
func IsBTC(signingAlgo common.Hash) bool { return signingAlgo == BTCSignAlgo }

// ErrBTCBackupUnsupported is returned when a backup or restore path is asked to
// handle Bitcoin key material.
//
// Backup for Bitcoin keys is deliberately out of scope for now. The paths that
// would handle it assume a fixed-length scalar, and a seed is neither that
// length nor that shape — so this fails CLOSED rather than silently producing a
// backup that cannot restore a working wallet.
var ErrBTCBackupUnsupported = errors.New("backup and restore are not supported for bitcoin keys")
