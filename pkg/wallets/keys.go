package wallets

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"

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
	// A Bitcoin key needs a key type that names its coin.
	if IsBTC(kg.SigningAlgo) {
		if _, err := BTCKeyParams(kg.KeyType); err != nil {
			return nil, err
		}
	}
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
		Settings:           make(hexutil.Bytes, 0),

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

// SignBTCInput signs a BIP-143 sighash, without further hashing, with the key
// at the given coordinates below m/87'/coin'.
func (w *Wallet) SignBTCInput(account uint32, chain uint8, index uint32, sighash []byte) ([]byte, error) {
	params, err := w.btcParams()
	if err != nil {
		return nil, err
	}
	if len(sighash) != 32 {
		return nil, fmt.Errorf("sighash is %d bytes, want 32", len(sighash))
	}
	key, err := BTCDeriveKey(w.PrivateKey, params, account, chain, index)
	if err != nil {
		return nil, err
	}
	priv, err := key.ECPrivKey()
	if err != nil {
		return nil, fmt.Errorf("extracting private key: %w", err)
	}
	return signBTCSighash(priv, sighash)
}

// BTCPubKey returns the compressed public key at the given coordinates below
// m/87'/coin'.
func (w *Wallet) BTCPubKey(account uint32, chain uint8, index uint32) ([]byte, error) {
	params, err := w.btcParams()
	if err != nil {
		return nil, err
	}
	key, err := BTCDeriveKey(w.PrivateKey, params, account, chain, index)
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
	case BTCSignAlgo:
		params, err := w.btcParams()
		if err != nil {
			return nil, err
		}
		prv, err := btcWalletPrivateKey(w.PrivateKey, params)
		if err != nil {
			return nil, err
		}
		return signSHA256dSecp256k1ECDSA(prv, msg)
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
	case BTCSignAlgo:
		return verifySHA256dSecp256k1ECDSA(msg, signature, publicKey)
	default:
		return errors.New("unsupported signing algorithm")
	}
}

// CheckPublicKey checks that a public key has the form the signing algorithm
// publishes: a 64-byte secp256k1 point, or for Bitcoin a Base58Check extended
// public key at m/87'/coin'.
func CheckPublicKey(publicKey []byte, signingAlgo common.Hash) error {
	switch signingAlgo {
	case XRPSignAlgo, EVMSignAlgo, VRFAlgo:
		_, err := types.ParsePubKeyBytes(publicKey)
		return err
	case BTCSignAlgo:
		_, err := parsePublishedBTCKey(publicKey)
		return err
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
		// The Base58Check extended public key at m/87'/coin'.
		params, err := w.btcParams()
		if err != nil {
			return nil, err
		}
		key, err := btcPublishedKey(w.PrivateKey, params)
		if err != nil {
			return nil, fmt.Errorf("cannot derive the extended public key: %w", err)
		}

		return []byte(key), nil
	default:
		return nil, errors.New("unsupported signing algorithm")
	}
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
		// A BIP-32 seed; signing keys are derived from it.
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
