package wallets

// Bitcoin key material, which differs from every other algorithm this node
// holds in one structural way: it is HIERARCHICAL.
//
// An XRP or EVM wallet stores a single 32-byte scalar and signs with it
// directly. A Bitcoin wallet signs each transaction input with a DIFFERENT key,
// chosen by coordinates the signing envelope carries — so what is stored is a
// BIP-32 seed, and the signing key is derived on demand.
//
// The published key is the extended public key at m/87', BIP-87's multisig
// purpose level. Every level below it is a non-hardened step that anyone
// holding the published key can take:
//
//	m / 87' / coin / account / chain / index
//
// So the n published keys are enough for the other key holders, the verifier
// and the proposer to derive every address of the wallet. The published key is
// not bound to a network: coin is chosen per instruction from the envelope's
// source ID. A bare point could not derive anything, so the chain code travels
// with the key: what is published is the key's 78-byte BIP-32 serialization,
// which fits KeyExistence.publicKey (`bytes`) with no contract change.

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/flare-foundation/fcc-node/pkg/btcenvelope"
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

// Source IDs of the Bitcoin sources, as the contracts register them.
var (
	BTCSourceID     = utils.ToHash("BTC")
	BTCTestSourceID = utils.ToHash("testBTC")
)

// btcSeedLen is the entropy used for a new master key. 32 bytes sits between
// BIP-32's 16-byte minimum and 64-byte maximum and matches the strength of the
// secp256k1 keys it will derive.
const btcSeedLen = 32

// BTCPurpose is BIP-87's purpose index: multisig accounts. The published key
// is m/87', and coin, account, chain and index are non-hardened children below
// it.
const BTCPurpose = 87

// btcHDParams fixes the version bytes every Bitcoin extended key carries.
//
// The published key is not bound to a network, so it has one form rather than
// one per network, and the mainnet version bytes are that form. Nothing else
// in these parameters matters here: the machine derives keys and scripts, and
// never encodes an address.
var btcHDParams = &chaincfg.MainNetParams

// BTCCoinType is the SLIP-44 coin type for a source: 0 for Bitcoin, 1 for its
// test networks. The coin level sits below the published key, so it is chosen
// per instruction rather than fixed when the key is generated.
func BTCCoinType(sourceID common.Hash) (uint32, error) {
	switch sourceID {
	case BTCSourceID:
		return 0, nil
	case BTCTestSourceID:
		return 1, nil
	default:
		return 0, fmt.Errorf("source %q is not a bitcoin source", strings.TrimRight(string(sourceID[:]), "\x00"))
	}
}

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

// btcPurposeKey derives m/87' from the stored seed: the level that is
// published, and the one every address hangs beneath.
func btcPurposeKey(seed []byte) (*hdkeychain.ExtendedKey, error) {
	master, err := hdkeychain.NewMaster(seed, btcHDParams)
	if err != nil {
		return nil, fmt.Errorf("deriving master key: %w", err)
	}
	purpose, err := master.Derive(hdkeychain.HardenedKeyStart + BTCPurpose)
	if err != nil {
		return nil, fmt.Errorf("deriving purpose %d': %w", BTCPurpose, err)
	}
	return purpose, nil
}

// btcPublishedKey is the extended PUBLIC key at m/87' in its BIP-32
// serialization, the material that goes on chain in KeyExistence.publicKey.
//
// It is neutered deliberately and not as a formality: this value is published,
// and an extended PRIVATE key would hand every derived key to anyone reading
// the chain.
func btcPublishedKey(seed []byte) ([]byte, error) {
	k, err := btcPurposeKey(seed)
	if err != nil {
		return nil, err
	}
	pub, err := k.Neuter()
	if err != nil {
		return nil, fmt.Errorf("neutering wallet key: %w", err)
	}
	return serializeBTCPublicKey(pub)
}

// serializeBTCPublicKey writes an extended public key in BIP-32's serialization
// format: version, depth, parent fingerprint, child number, chain code, key.
func serializeBTCPublicKey(k *hdkeychain.ExtendedKey) ([]byte, error) {
	if k.IsPrivate() {
		return nil, errors.New("refusing to serialize an extended private key")
	}
	pub, err := k.ECPubKey()
	if err != nil {
		return nil, fmt.Errorf("extracting public key: %w", err)
	}
	out := make([]byte, btcenvelope.ExtendedKeyLen)
	copy(out[0:4], k.Version())
	out[4] = k.Depth()
	binary.BigEndian.PutUint32(out[5:9], k.ParentFingerprint())
	binary.BigEndian.PutUint32(out[9:13], k.ChildIndex())
	copy(out[13:45], k.ChainCode())
	copy(out[45:78], pub.SerializeCompressed())
	return out, nil
}

// parseBTCPublicKey reads an extended public key in BIP-32's serialization
// format. The key must be a valid compressed point, which also excludes the
// form a serialized private key takes.
func parseBTCPublicKey(b []byte) (*hdkeychain.ExtendedKey, error) {
	if len(b) != btcenvelope.ExtendedKeyLen {
		return nil, fmt.Errorf("extended key is %d bytes, want %d", len(b), btcenvelope.ExtendedKeyLen)
	}
	if _, err := btcec.ParsePubKey(b[45:78]); err != nil {
		return nil, fmt.Errorf("extended key does not hold a public key: %w", err)
	}
	return hdkeychain.NewExtendedKey(
		bytes.Clone(b[0:4]), bytes.Clone(b[45:78]), bytes.Clone(b[13:45]), bytes.Clone(b[5:9]),
		b[4], binary.BigEndian.Uint32(b[9:13]), false), nil
}

// BTCDeriveKey returns the private key for one address: coin, account, chain
// (0 external / 1 internal), then index, all non-hardened below m/87'.
//
// The coordinates come from the envelope, so they are untrusted input; the
// bounds below keep a malformed envelope from steering derivation into the
// hardened range, where the meaning of the path silently changes and the key
// no longer matches what the published key derives.
func BTCDeriveKey(seed []byte, coin, account uint32, chain uint8, index uint32) (*hdkeychain.ExtendedKey, error) {
	if coin >= hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("coin type %d is in the hardened range", coin)
	}
	if account >= hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("account index %d is in the hardened range", account)
	}
	if index >= hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("address index %d is in the hardened range", index)
	}
	if chain > 1 {
		return nil, fmt.Errorf("chain %d is not 0 (external) or 1 (internal)", chain)
	}
	k, err := btcPurposeKey(seed)
	if err != nil {
		return nil, err
	}
	for _, step := range []struct {
		name  string
		index uint32
	}{
		{"coin type", coin},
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

// parsePublishedBTCKey reads a key in the form a machine publishes: an extended
// public key with the fixed version bytes, at m/87'.
//
// Published keys reach the machine from outside — in an envelope, or in a
// backup being checked — so each is held to that form. A key that fails is not
// a wallet key, and using it would only build scripts no input pays or check
// signatures against the wrong key.
func parsePublishedBTCKey(b []byte) (*hdkeychain.ExtendedKey, error) {
	k, err := parseBTCPublicKey(b)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(k.Version(), btcHDParams.HDPublicKeyID[:]) {
		return nil, errors.New("extended key does not carry the xpub version bytes")
	}
	if k.Depth() != 1 || k.ChildIndex() != hdkeychain.HardenedKeyStart+BTCPurpose {
		return nil, fmt.Errorf("extended key is not published at m/%d'", BTCPurpose)
	}
	return k, nil
}

// btcCoinXpubs takes each published key one public step down, to its coin
// level, which is where the account, chain and index derivation of the
// go-flare-common address functions starts. Those functions take keys in the
// base58 text form, so that is what is returned.
func btcCoinXpubs(parentKeys [][]byte, coin uint32) ([]string, error) {
	if coin >= hdkeychain.HardenedKeyStart {
		return nil, fmt.Errorf("coin type %d is in the hardened range", coin)
	}
	out := make([]string, len(parentKeys))
	for i, b := range parentKeys {
		k, err := parsePublishedBTCKey(b)
		if err != nil {
			return nil, fmt.Errorf("signing key %d: %w", i, err)
		}
		c, err := k.Derive(coin)
		if err != nil {
			return nil, fmt.Errorf("deriving coin type %d of signing key %d: %w", coin, i, err)
		}
		out[i] = c.String()
	}
	return out, nil
}

// btcPurposePrivateKey is the private key at m/87', the key whose public half is
// published. It signs the wallet's own protocol messages, such as its backups,
// and nothing on Bitcoin: every transaction input is signed by a key below it,
// so none of its signatures can be taken for a Bitcoin signature.
func btcPurposePrivateKey(seed []byte) (*ecdsa.PrivateKey, error) {
	k, err := btcPurposeKey(seed)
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
