package backup

import (
	"crypto/ecdsa"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/flare-foundation/fcc-node/pkg/types"
	"github.com/flare-foundation/fcc-node/pkg/wallets"
)

// payloadFor builds a KeyDirectBackupPayload whose BackupID.PublicKey is
// the secp256k1 public key derived from priv.
func payloadFor(t *testing.T, priv *ecdsa.PrivateKey) *KeyDirectBackupPayload {
	t.Helper()

	pubBytes := types.PubKeyToBytes(&priv.PublicKey)
	return &KeyDirectBackupPayload{
		BackupID: wallets.WalletBackupID{
			TeeID:         common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
			WalletID:      common.HexToHash("0xabcdef"),
			KeyID:         1,
			PublicKey:     hexutil.Bytes(pubBytes),
			KeyType:       wallets.EVMType,
			SigningAlgo:   wallets.EVMSignAlgo,
			RewardEpochID: 1,
			RandomNonce:   common.HexToHash("0xbeef"),
		},
		Status: wallets.WalletStatus{},
	}
}

func TestWalletFromKeyDirectBackupPayloadMatchingKey(t *testing.T) {
	priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	payload := payloadFor(t, priv)
	w, err := WalletFromKeyDirectBackupPayload(payload, common.BigToHash(priv.D).Bytes())
	require.NoError(t, err)
	require.True(t, w.Restored)
	require.Equal(t, payload.BackupID.WalletID, w.WalletID)
	require.Equal(t, payload.BackupID.KeyID, w.KeyID)
}

func TestWalletFromKeyDirectBackupPayloadMismatchedPublicKey(t *testing.T) {
	realPriv, err := crypto.GenerateKey()
	require.NoError(t, err)
	imposterPriv, err := crypto.GenerateKey()
	require.NoError(t, err)

	payload := payloadFor(t, imposterPriv)

	_, err = WalletFromKeyDirectBackupPayload(payload, common.BigToHash(realPriv.D).Bytes())
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match BackupID.PublicKey")
}

func TestWalletFromKeyDirectBackupPayloadEmptyPublicKey(t *testing.T) {
	priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	payload := payloadFor(t, priv)
	payload.BackupID.PublicKey = nil

	_, err = WalletFromKeyDirectBackupPayload(payload, common.BigToHash(priv.D).Bytes())
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match BackupID.PublicKey")
}

func TestWalletFromKeyDirectBackupPayloadClearsSettings(t *testing.T) {
	priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	payload := payloadFor(t, priv)
	payload.SettingsVersion = common.HexToHash("0x1234")
	payload.Settings = hexutil.Bytes{0x01, 0x02, 0x03}

	w, err := WalletFromKeyDirectBackupPayload(payload, common.BigToHash(priv.D).Bytes())
	require.NoError(t, err)
	require.Equal(t, common.Hash{}, w.SettingsVersion)
	require.Empty(t, w.Settings)
}

// A bitcoin key is backed up under its published key and restores only from
// its own seed, under its own key type.
func TestKeyDirectBackupPayloadForABitcoinKey(t *testing.T) {
	newBTCWallet := func() *wallets.Wallet {
		seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
		require.NoError(t, err)
		return &wallets.Wallet{
			WalletID:    common.HexToHash("0xabcdef"),
			KeyID:       1,
			PrivateKey:  seed,
			KeyType:     wallets.TestBTCType,
			SigningAlgo: wallets.BTCSignAlgo,
			Status:      &wallets.WalletStatus{},
		}
	}
	w := newBTCWallet()

	payload, err := NewKeyDirectBackupPayload(w, common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), hexutil.Bytes{0x01}, 1, common.HexToHash("0xbeef"))
	require.NoError(t, err)
	published, err := w.PubKey()
	require.NoError(t, err)
	require.Equal(t, hexutil.Bytes(published), payload.BackupID.PublicKey)

	restored, err := WalletFromKeyDirectBackupPayload(payload, w.PrivateKey)
	require.NoError(t, err)
	require.Equal(t, w.PrivateKey, restored.PrivateKey)
	require.Equal(t, w.KeyType, restored.KeyType)
	require.True(t, restored.Restored)

	// Another seed -> should fail
	_, err = WalletFromKeyDirectBackupPayload(payload, newBTCWallet().PrivateKey)
	require.ErrorContains(t, err, "does not match BackupID.PublicKey")

	// The same seed under the other key type -> should fail
	payload.BackupID.KeyType = wallets.BTCType
	_, err = WalletFromKeyDirectBackupPayload(payload, w.PrivateKey)
	require.ErrorContains(t, err, "does not match BackupID.PublicKey")
}
