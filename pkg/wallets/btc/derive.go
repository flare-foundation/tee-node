package btc

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/crypto/secp256k1"
	"github.com/flare-foundation/go-flare-common/pkg/btc/account"
)

// masterHMACKey is the HMAC key BIP-32 derives a master key with.
var masterHMACKey = []byte("Bitcoin seed")

// extendedPrivateKey is a BIP-32 extended private key. Derivation is constant
// time in the key: it uses HMAC-SHA512 and constant-time scalar arithmetic,
// and computes public keys with libsecp256k1's constant-time multiplication.
type extendedPrivateKey struct {
	key       btcec.ModNScalar
	chainCode [32]byte
}

// zero clears the key material.
func (k *extendedPrivateKey) zero() {
	k.key.Zero()
	clear(k.chainCode[:])
}

// newMaster derives the BIP-32 master key from a seed.
func newMaster(seed []byte) (extendedPrivateKey, error) {
	if len(seed) < hdkeychain.MinSeedBytes || len(seed) > hdkeychain.MaxSeedBytes {
		return extendedPrivateKey{}, hdkeychain.ErrInvalidSeedLen
	}
	mac := hmac.New(sha512.New, masterHMACKey)
	_, _ = mac.Write(seed)
	ilr := mac.Sum(nil)
	defer clear(ilr)

	var m extendedPrivateKey
	if overflow := m.key.SetByteSlice(ilr[:32]); overflow || m.key.IsZero() {
		return extendedPrivateKey{}, hdkeychain.ErrUnusableSeed
	}
	copy(m.chainCode[:], ilr[32:])
	return m, nil
}

// child derives the private child key at index i (BIP-32 CKDpriv). Indices
// from hdkeychain.HardenedKeyStart up are hardened.
func (k *extendedPrivateKey) child(i uint32) (extendedPrivateKey, error) {
	var data [33 + 4]byte
	defer clear(data[:])
	if i >= hdkeychain.HardenedKeyStart {
		k.key.PutBytesUnchecked(data[1:33])
	} else {
		pub, err := publicKey(&k.key)
		if err != nil {
			return extendedPrivateKey{}, err
		}
		copy(data[:33], pub)
	}
	binary.BigEndian.PutUint32(data[33:], i)

	mac := hmac.New(sha512.New, k.chainCode[:])
	_, _ = mac.Write(data[:])
	ilr := mac.Sum(nil)
	defer clear(ilr)

	var childKey extendedPrivateKey
	if overflow := childKey.key.SetByteSlice(ilr[:32]); overflow {
		return extendedPrivateKey{}, hdkeychain.ErrInvalidChild
	}
	childKey.key.Add(&k.key)
	if childKey.key.IsZero() {
		return extendedPrivateKey{}, hdkeychain.ErrInvalidChild
	}
	copy(childKey.chainCode[:], ilr[32:])
	return childKey, nil
}

// publicKey returns the compressed public key of a private key, computed with
// libsecp256k1's constant-time multiplication.
func publicKey(key *btcec.ModNScalar) ([]byte, error) {
	var kb [32]byte
	key.PutBytes(&kb)
	defer clear(kb[:])
	x, y := secp256k1.S256().ScalarBaseMult(kb[:])
	if x == nil {
		return nil, errors.New("private key is not a valid scalar")
	}
	pub := make([]byte, 33)
	pub[0] = 0x02 | byte(y.Bit(0))
	x.FillBytes(pub[1:])
	return pub, nil
}

// walletKey derives the extended private key at m/87'/coin'.
func walletKey(seed []byte, params *chaincfg.Params) (extendedPrivateKey, error) {
	coinType, err := account.CoinTypeFor(params)
	if err != nil {
		return extendedPrivateKey{}, err
	}
	master, err := newMaster(seed)
	if err != nil {
		return extendedPrivateKey{}, fmt.Errorf("deriving master key: %w", err)
	}
	defer master.zero()
	purpose, err := master.child(hdkeychain.HardenedKeyStart + account.Purpose)
	if err != nil {
		return extendedPrivateKey{}, fmt.Errorf("deriving purpose %d': %w", account.Purpose, err)
	}
	defer purpose.zero()
	coin, err := purpose.child(hdkeychain.HardenedKeyStart + coinType)
	if err != nil {
		return extendedPrivateKey{}, fmt.Errorf("deriving coin type %d': %w", coinType, err)
	}
	return coin, nil
}

// deriveKey derives the private key at m/87'/coin'/account/chain/index. The
// coordinates must be in the non-hardened range.
func deriveKey(seed []byte, params *chaincfg.Params, account uint32, chain uint8, index uint32) (extendedPrivateKey, error) {
	if account >= hdkeychain.HardenedKeyStart {
		return extendedPrivateKey{}, fmt.Errorf("account index %d is in the hardened range", account)
	}
	if index >= hdkeychain.HardenedKeyStart {
		return extendedPrivateKey{}, fmt.Errorf("address index %d is in the hardened range", index)
	}
	if chain > 1 {
		return extendedPrivateKey{}, fmt.Errorf("chain %d is not 0 (external) or 1 (internal)", chain)
	}
	k, err := walletKey(seed, params)
	if err != nil {
		return extendedPrivateKey{}, err
	}
	for _, step := range []struct {
		name  string
		index uint32
	}{
		{"account", account},
		{"chain", uint32(chain)},
		{"index", index},
	} {
		next, err := k.child(step.index)
		k.zero()
		if err != nil {
			return extendedPrivateKey{}, fmt.Errorf("deriving %s %d: %w", step.name, step.index, err)
		}
		k = next
	}
	return k, nil
}
