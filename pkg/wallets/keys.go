package wallets

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"

	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/chaincfg"

	"github.com/flare-foundation/fcc-node/pkg/types"
	"github.com/flare-foundation/fcc-node/pkg/utils"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/go-flare-common/pkg/tee/structs/wallet"
)

// Wallet is a struct carrying the private key of particular wallet. It
// should never be modified (apart from WalletStatus), after being created.
type Wallet struct {
	WalletID    common.Hash
	KeyID       uint64
	PrivateKey  []byte
	KeyType     common.Hash
	SigningAlgo common.Hash

	Restored bool

	AdminPublicKeys    []*ecdsa.PublicKey
	AdminsThreshold    uint64
	Cosigners          []common.Address
	CosignersThreshold uint64

	SettingsVersion common.Hash
	Settings        hexutil.Bytes

	Status *WalletStatus
}

type WalletStatus struct {
	Nonce        uint64      `json:"nonce"`
	PausingNonce common.Hash `json:"pausingNonce"`
	StatusCode   uint8       `json:"statusCode"`
}

// GenerateNewKey creates a wallet from the key generate instruction payload.
func GenerateNewKey(kg wallet.IWalletKeyManagerKeyGenerate) (*Wallet, error) {
	sk, err := GenerateKey(kg.SigningAlgo)
	if err != nil {
		return nil, err
	}
	adminsPubKeys, err := utils.ParsePubKeys(kg.ConfigConstants.AdminsPublicKeys)
	if err != nil {
		return nil, err
	}

	newWallet := &Wallet{
		WalletID:           kg.WalletId,
		KeyID:              kg.KeyId,
		PrivateKey:         sk,
		KeyType:            kg.KeyType,
		SigningAlgo:        kg.SigningAlgo,
		Restored:           false,
		AdminPublicKeys:    adminsPubKeys,
		AdminsThreshold:    kg.ConfigConstants.AdminsThreshold,
		Cosigners:          kg.ConfigConstants.Cosigners,
		CosignersThreshold: kg.ConfigConstants.CosignersThreshold,
		SettingsVersion:    common.Hash{},
		// A Bitcoin key is published as an XPUB, and an xpub's version bytes
		// are network specific — so the network has to be known BEFORE the
		// k-of-n binding exists, which is only assembled once every
		// participant's key has been confirmed. Seed it here as a plain
		// string; the binding that later replaces these settings carries the
		// same value. Without this the key publishes in the mainnet form and
		// every later derivation against another network fails on the version
		// byte.
		Settings: btcInitialSettings(kg.SigningAlgo),

		Status: &WalletStatus{Nonce: 0, StatusCode: 0},
	}

	return newWallet, nil
}

// Copy returns a deep copy of the wallet.
func (w *Wallet) Copy() *Wallet {
	walletCopy := &Wallet{
		WalletID:    w.WalletID,
		KeyID:       w.KeyID,
		PrivateKey:  append(make([]byte, 0, len(w.PrivateKey)), w.PrivateKey...),
		KeyType:     w.KeyType,
		SigningAlgo: w.SigningAlgo,

		Restored: w.Restored,

		AdminPublicKeys:    make([]*ecdsa.PublicKey, len(w.AdminPublicKeys)),
		AdminsThreshold:    w.AdminsThreshold,
		Cosigners:          make([]common.Address, len(w.Cosigners)),
		CosignersThreshold: w.CosignersThreshold,

		SettingsVersion: w.SettingsVersion,
		Settings:        make([]byte, len(w.Settings)),

		Status: &WalletStatus{
			Nonce:        w.Status.Nonce,
			StatusCode:   w.Status.StatusCode,
			PausingNonce: w.Status.PausingNonce,
		},
	}
	copy(walletCopy.AdminPublicKeys, w.AdminPublicKeys)
	copy(walletCopy.Cosigners, w.Cosigners)
	copy(walletCopy.Settings, w.Settings)

	return walletCopy
}

// KeyExistenceProof builds a key existence proof for the wallet. It fails if
// the wallet's public key cannot be derived, so a proof is never produced with
// an unset key.
func (w *Wallet) KeyExistenceProof(teeID common.Address) (*wallet.IWalletKeyManagerKeyExistence, error) {
	walletPubKey, err := w.PubKey()
	if err != nil {
		return nil, err
	}

	adminPubKeys := make([]wallet.PublicKey, len(w.AdminPublicKeys))
	for i, pubKey := range w.AdminPublicKeys {
		pkt := types.PubKeyToStruct(pubKey)

		adminPubKeys[i] = wallet.PublicKey{
			X: pkt.X,
			Y: pkt.Y,
		}
	}

	return &wallet.IWalletKeyManagerKeyExistence{
		TeeId:       teeID,
		WalletId:    w.WalletID,
		KeyId:       w.KeyID,
		KeyType:     w.KeyType,
		SigningAlgo: w.SigningAlgo,
		PublicKey:   walletPubKey,
		Nonce:       new(big.Int).SetUint64(w.Status.Nonce),
		Restored:    w.Restored,
		ConfigConstants: wallet.IWalletKeyManagerKeyConfigConstants{
			AdminsPublicKeys:   adminPubKeys,
			AdminsThreshold:    w.AdminsThreshold,
			Cosigners:          w.Cosigners,
			CosignersThreshold: w.CosignersThreshold,
		},
		SettingsVersion: w.SettingsVersion,
		Settings:        w.Settings,
	}, nil
}

// SignBTCInput signs one BIP-143 sighash with the key at the given derivation
// coordinates.
//
// The sighash is already a double SHA-256, so it is signed as-is: hashing it
// again would produce a signature no Bitcoin verifier accepts.
func (w *Wallet) SignBTCInput(account uint32, chain uint8, index uint32, sighash []byte) ([]byte, error) {
	if w.SigningAlgo != BTCSignAlgo {
		return nil, errors.New("wallet is not a bitcoin wallet")
	}
	if len(sighash) != 32 {
		return nil, fmt.Errorf("sighash is %d bytes, want 32", len(sighash))
	}
	key, err := BTCDeriveKey(w.PrivateKey, w.btcParams(), account, chain, index)
	if err != nil {
		return nil, err
	}
	priv, err := key.ECPrivKey()
	if err != nil {
		return nil, fmt.Errorf("extracting private key: %w", err)
	}
	return btcecdsa.Sign(priv, sighash).Serialize(), nil
}

// BTCPubKey returns the compressed public key at the given coordinates, which
// is what the witness script for that address is built from.
func (w *Wallet) BTCPubKey(account uint32, chain uint8, index uint32) ([]byte, error) {
	if w.SigningAlgo != BTCSignAlgo {
		return nil, errors.New("wallet is not a bitcoin wallet")
	}
	key, err := BTCDeriveKey(w.PrivateKey, w.btcParams(), account, chain, index)
	if err != nil {
		return nil, err
	}
	pub, err := key.ECPubKey()
	if err != nil {
		return nil, fmt.Errorf("extracting public key: %w", err)
	}
	return pub.SerializeCompressed(), nil
}

// Sign returns a cryptographic signature of the message using the wallet's signing algorithm.
func (w *Wallet) Sign(msg []byte) ([]byte, error) {
	switch w.SigningAlgo {
	case XRPSignAlgo:
		prv := ToECDSAUnsafe(w.PrivateKey)
		return signSHA512HalfSecp256k1ECDSA(prv, msg)
	case EVMSignAlgo:
		prv := ToECDSAUnsafe(w.PrivateKey)
		return signKeccak256Secp256k1ECDSA(prv, msg)
	case VRFAlgo:
		prv := ToECDSAUnsafe(w.PrivateKey)
		return signVRF(prv, msg)
	default:
		return nil, errors.New("unsupported signing algorithm")
	}
}

// VerifySignature checks that the signature over msg is valid for the given public key and signing algorithm.
func VerifySignature(msg, signature, publicKey []byte, signingAlgo common.Hash) error {
	switch signingAlgo {
	case XRPSignAlgo:
		return verifySHA512HalfSecp256k1ECDSA(msg, signature, publicKey)
	case EVMSignAlgo:
		return verifyKeccak256Secp256k1ECDSA(msg, signature, publicKey)
	case VRFAlgo:
		return verifyVRF(msg, signature, publicKey)
	default:
		return errors.New("unsupported signing algorithm")
	}
}

// Decrypt decrypts an encrypted message using the supplied private key based on type of key.
func (w *Wallet) Decrypt(cipher []byte) ([]byte, error) {
	switch w.SigningAlgo {
	case XRPSignAlgo, EVMSignAlgo:
		return utils.Decrypt(cipher, ToECDSAUnsafe(w.PrivateKey))

	default:
		return nil, errors.New("wallet does not support decryption")
	}
}

// PubKey derives the wallet's public key from its secret according to the
// signing algorithm. The secret is validated rather than assumed well-formed.
func (w *Wallet) PubKey() ([]byte, error) {
	switch w.SigningAlgo {
	case XRPSignAlgo, EVMSignAlgo, VRFAlgo:
		prv, err := crypto.ToECDSA(w.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("secret is not a valid secp256k1 scalar: %w", err)
		}

		return types.PubKeyToBytes(&prv.PublicKey), nil

	case BTCSignAlgo:
		// The EXTENDED public key, not a point. A k-of-n P2WSH address is
		// derived from the n participants' xpubs; a bare point cannot derive
		// anything, so the chain code has to travel with it.
		//
		// This used to swallow the error and return an empty slice — the exact
		// silent-failure shape main's error return exists to remove, and worse
		// here, because an empty xpub still serialises into a key-existence
		// proof and only surfaces later as an address nobody can derive.
		xpub, err := btcXpub(w.PrivateKey, w.btcParams())
		if err != nil {
			return nil, fmt.Errorf("cannot derive the extended public key: %w", err)
		}

		return []byte(xpub), nil
	default:
		return nil, errors.New("unsupported signing algorithm")
	}
}

// btcParams resolves the network this wallet derives against.
//
// The network lives in the wallet's settings once a binding exists, and in
// configuration: two wallets on one machine may target different networks, and
// a key's identity includes the network it was published under.
func (w *Wallet) btcParams() *chaincfg.Params {
	params, err := BTCNetParams(w.btcNetwork())
	if err != nil {
		return &chaincfg.MainNetParams
	}
	return params
}

// GenerateKey creates a new private key for the signing algorithm.
func GenerateKey(signingAlgo common.Hash) ([]byte, error) {
	switch signingAlgo {
	case XRPSignAlgo, EVMSignAlgo, VRFAlgo:
		sk, err := crypto.GenerateKey()
		if err != nil {
			return nil, err
		}
		return common.BigToHash(sk.D).Bytes(), nil
	case BTCSignAlgo:
		// A hierarchy, not a single key: what is stored is the seed every
		// per-input signing key is derived from.
		return generateBTCMaster()
	default:
		return nil, errors.New("unsupported signing algorithm")
	}
}

// ToECDSAUnsafe converts a private key from byte slice to *ecdsa.PrivateKey.
// Use only if you are sure that bytes represent a valid private key.
//
// Based on go-ethereum's crypto.ToECDSAUnsafe.
func ToECDSAUnsafe(sk []byte) *ecdsa.PrivateKey {
	priv := new(ecdsa.PrivateKey)
	priv.Curve = crypto.S256()
	priv.D = new(big.Int).SetBytes(sk)
	priv.PublicKey.X, priv.PublicKey.Y = priv.Curve.ScalarBaseMult(sk) //nolint:staticcheck // QF1008: explicit PublicKey; SA1019 ScalarBaseMult: crypto/ecdh lacks secp256k1

	return priv
}
