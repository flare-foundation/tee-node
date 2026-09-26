package backup_test

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"math"
	"testing"

	"github.com/flare-foundation/fcc-node/internal/settings"
	"github.com/flare-foundation/fcc-node/internal/testutils"
	"github.com/flare-foundation/fcc-node/internal/wallets/backup"
	"github.com/flare-foundation/fcc-node/pkg/types"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	"github.com/flare-foundation/fcc-node/pkg/wallets"
	pbackup "github.com/flare-foundation/fcc-node/pkg/wallets/backup"
	"github.com/stretchr/testify/require"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/assert"
)

var mockWalletID = common.HexToHash("0xabcdef")
var mockKeyID = uint64(1)

func TestBackupAndRecover(t *testing.T) {
	testNode, _, _ := testutils.Setup(t)
	chainID, _ := testNode.ChainID()

	idPair := wallets.KeyIDPair{WalletID: mockWalletID, KeyID: mockKeyID}
	sk, err := crypto.GenerateKey()
	assert.NoError(t, err)

	// Generate admin and provider public keys
	adminKeys, providerKeys := generateTestKeys(t, 3, 2)

	adminPubKeys := privateKeysToPublicKeys(t, adminKeys)
	providerPubKeys := privateKeysToPublicKeys(t, providerKeys)

	weights := []uint16{7, 20}
	normalizationParam := 27
	dataProvidersBackupThreshold := uint64(22)
	adminsThreshold := uint64(2)
	rewardEpochID := uint32(100)

	baseWallet := &wallets.Wallet{
		WalletID:    idPair.WalletID,
		KeyID:       idPair.KeyID,
		PrivateKey:  common.BigToHash(sk.D).Bytes(),
		KeyType:     wallets.XRPType,
		SigningAlgo: wallets.XRPSignAlgo,
		Restored:    false,

		AdminPublicKeys:    adminPubKeys,
		AdminsThreshold:    adminsThreshold,
		Cosigners:          []common.Address{common.HexToAddress("aa")},
		CosignersThreshold: 1,

		Status: &wallets.WalletStatus{},

		SettingsVersion: common.Hash{},
		Settings:        hexutil.Bytes{},
	}

	t.Run("Unsupported signing algorithm should fail", func(t *testing.T) {
		unsupportedAlgoWallet := *baseWallet
		unsupportedAlgoWallet.SigningAlgo = utils.ToHash("BLS-12-381")
		_, err = backup.BackupWallet(&unsupportedAlgoWallet, providerPubKeys, weights, rewardEpochID, testNode.TeeID(), chainID, uint16(normalizationParam), dataProvidersBackupThreshold)
		assert.Error(t, err)
	})

	btcSeed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)

	algoTests := []struct {
		name        string
		keyType     common.Hash
		signingAlgo common.Hash
		// secret replaces the base wallet's key when set.
		secret []byte
	}{
		{"XRP", wallets.XRPType, wallets.XRPSignAlgo, nil},
		{"EVM", wallets.EVMType, wallets.EVMSignAlgo, nil},
		{"VRF", wallets.EVMType, wallets.VRFAlgo, nil},
		{"BTC", wallets.BTCType, wallets.BTCSignAlgo, btcSeed},
		{"testBTC", wallets.TestBTCType, wallets.BTCSignAlgo, btcSeed},
		// A seed above the secp256k1 group order, which only a field larger
		// than 2^256 can share without reducing it to a different seed.
		{"BTC, seed above the group order", wallets.BTCType, wallets.BTCSignAlgo, bytes.Repeat([]byte{0xff}, 32)},
	}

	for _, tc := range algoTests {
		t.Run("Backup and recover wallet should succeed ("+tc.name+")", func(t *testing.T) {
			givenWallet := *baseWallet
			givenWallet.KeyType = tc.keyType
			givenWallet.SigningAlgo = tc.signingAlgo
			if tc.secret != nil {
				givenWallet.PrivateKey = tc.secret
			}

			// Backup the wallet
			walletBackup, err := backup.BackupWallet(&givenWallet, providerPubKeys, weights, rewardEpochID, testNode.TeeID(), chainID, uint16(normalizationParam), dataProvidersBackupThreshold)
			assert.NoError(t, err)
			assert.NotNil(t, walletBackup)

			// Add TEE signature (normally done by the TEE processor)
			signHash, err := walletBackup.TEESignHash(chainID)
			assert.NoError(t, err)
			walletBackup.TEESignature, err = testNode.Sign(signHash[:])
			assert.NoError(t, err)

			err = walletBackup.Check(chainID)
			assert.NoError(t, err)

			// Decrypt admin and provider shares
			adminKeyShares, providerKeyShares := decryptAllShares(t, walletBackup.AdminEncryptedParts, walletBackup.ProviderEncryptedParts, adminKeys, providerKeys, chainID)

			// Recover the wallet
			recoveredWallet, err := backup.RecoverWallet(
				append(adminKeyShares, providerKeyShares...),
				&walletBackup.WalletBackupMetaData,
			)
			assert.NoError(t, err)
			givenWallet.Restored = true
			assert.Equal(t, &givenWallet, recoveredWallet)
		})
	}

	// Settings are not carried in the backup metadata
	t.Run("Recovery clears wallet settings", func(t *testing.T) {
		givenWallet := *baseWallet
		givenWallet.SettingsVersion = common.HexToHash("0x1234")
		givenWallet.Settings = hexutil.Bytes{0x01, 0x02, 0x03}

		walletBackup, err := backup.BackupWallet(&givenWallet, providerPubKeys, weights, rewardEpochID, testNode.TeeID(), chainID, uint16(normalizationParam), dataProvidersBackupThreshold)
		assert.NoError(t, err)

		adminKeyShares, providerKeyShares := decryptAllShares(t, walletBackup.AdminEncryptedParts, walletBackup.ProviderEncryptedParts, adminKeys, providerKeys, chainID)

		recoveredWallet, err := backup.RecoverWallet(
			append(adminKeyShares, providerKeyShares...),
			&walletBackup.WalletBackupMetaData,
		)
		assert.NoError(t, err)
		assert.Equal(t, common.Hash{}, recoveredWallet.SettingsVersion)
		assert.Empty(t, recoveredWallet.Settings)
	})
}

// maxActionResponseSize is the budget every action response must stay under.
const maxActionResponseSize = 1_500_000 // 1.5 MB

// TestBackupSizes guards the serialized size of wallet backups with the
// maximum supported numbers of admins and cosigners, 100 providers, and the
// production normalization and provider threshold. The TEEBackupResponse
// envelope becomes the action result's data, base64-encoded in the posted
// ActionResponse, and every posted action response must stay under 1.5 MB.
func TestBackupSizes(t *testing.T) {
	testNode, _, _ := testutils.Setup(t)
	chainID, err := testNode.ChainID()
	require.NoError(t, err)

	sk, err := crypto.GenerateKey()
	require.NoError(t, err)

	adminKeys, providerKeys := generateTestKeys(t, settings.MaxAdminsPerWalletKey, 100)
	adminPubKeys := privateKeysToPublicKeys(t, adminKeys)
	providerPubKeys := privateKeysToPublicKeys(t, providerKeys)
	cosigners := make([]common.Address, settings.MaxCosignersPerWalletKey)
	for i := range cosigners {
		cosigners[i] = common.BytesToAddress([]byte{byte(i + 1)})
	}

	weights := make([]uint16, len(providerKeys))
	for i := range weights {
		weights[i] = 10
	}

	baseWallet := &wallets.Wallet{
		WalletID:    mockWalletID,
		KeyID:       mockKeyID,
		PrivateKey:  common.BigToHash(sk.D).Bytes(),
		KeyType:     wallets.XRPType,
		SigningAlgo: wallets.XRPSignAlgo,

		AdminPublicKeys:    adminPubKeys,
		AdminsThreshold:    uint64(len(adminPubKeys)),
		Cosigners:          cosigners,
		CosignersThreshold: uint64(len(cosigners)),

		Status: &wallets.WalletStatus{},

		SettingsVersion: common.Hash{},
		Settings:        hexutil.Bytes{},
	}

	cases := []struct {
		name        string
		keyType     common.Hash
		signingAlgo common.Hash
	}{
		{"ECDSA", wallets.XRPType, wallets.XRPSignAlgo},
		{"VRF", wallets.EVMType, wallets.VRFAlgo},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			givenWallet := *baseWallet
			givenWallet.KeyType = tc.keyType
			givenWallet.SigningAlgo = tc.signingAlgo

			walletBackup, err := backup.BackupWallet(
				&givenWallet, providerPubKeys, weights, uint32(100), testNode.TeeID(),
				chainID, backup.NormalizationConstant, backup.DataProvidersThreshold,
			)
			require.NoError(t, err)

			signHash, err := walletBackup.TEESignHash(chainID)
			require.NoError(t, err)
			walletBackup.TEESignature, err = testNode.Sign(signHash[:])
			require.NoError(t, err)

			encoded, err := json.Marshal(walletBackup)
			require.NoError(t, err)

			response, err := json.Marshal(pbackup.TEEBackupResponse{
				BackupID:     walletBackup.WalletBackupID,
				WalletBackup: walletBackup,
			})
			require.NoError(t, err)

			posted, err := json.Marshal(types.ActionResponse{
				Result:    types.ActionResult{Status: 1, Version: settings.EncodingVersion, Data: response},
				Signature: make([]byte, 65),
			})
			require.NoError(t, err)

			t.Logf("%s wallet backup JSON: %d bytes (%.0f KB), TEEBackupResponse: %d bytes (%.0f KB), posted ActionResponse: %d bytes (%.0f KB)",
				tc.name, len(encoded), float64(len(encoded))/1024, len(response), float64(len(response))/1024, len(posted), float64(len(posted))/1024)
			require.Less(t, len(posted), maxActionResponseSize,
				"%s backup's posted response exceeds the 1.5 MB action-response budget; check the format and refresh docs/backup-restore.md", tc.name)
		})
	}
}

func TestSplitAndEncrypt(t *testing.T) {
	// Generate a private key
	privateKey, err := crypto.GenerateKey()
	assert.NoError(t, err)

	// Generate public keys for encryption
	keys, _ := generateTestKeys(t, 2, 0)
	encryptionPubKeys := privateKeysToPublicKeys(t, keys)

	signer := &wallets.Wallet{PrivateKey: common.BigToHash(privateKey.D).Bytes(), SigningAlgo: wallets.EVMSignAlgo}

	field, err := pbackup.FieldFor(wallets.EVMType, wallets.EVMSignAlgo)
	require.NoError(t, err)

	// Split and encrypt the key
	secret := common.BigToHash(privateKey.D).Bytes()
	encryptedShares, err := backup.SplitAndEncrypt(field, secret, encryptionPubKeys, 2, utils.ConstantSlice(uint16(1), 2), wallets.WalletBackupID{}, signer, false, uint64(31337))
	assert.NoError(t, err)
	assert.NotNil(t, encryptedShares)
}

func TestRecoverWithMissingShares(t *testing.T) {
	testNode, _, _ := testutils.Setup(t)
	chainID, _ := testNode.ChainID()

	idPair := wallets.KeyIDPair{WalletID: mockWalletID, KeyID: mockKeyID}
	sk, err := crypto.GenerateKey()
	assert.NoError(t, err)

	// Generate admin and provider public keys
	adminKeys, providerKeys := generateTestKeys(t, 3, 2)
	adminPubKeys := privateKeysToPublicKeys(t, adminKeys)
	providerPubKeys := privateKeysToPublicKeys(t, providerKeys)

	weights := []uint16{7, 20}
	normalizationParam := 27
	dataProvidersBackupThreshold := uint64(22)

	adminsThreshold := uint64(2)

	givenWallet := &wallets.Wallet{
		WalletID:    idPair.WalletID,
		KeyID:       idPair.KeyID,
		PrivateKey:  common.BigToHash(sk.D).Bytes(),
		KeyType:     wallets.XRPType,
		SigningAlgo: wallets.XRPSignAlgo,
		Restored:    false,

		AdminPublicKeys:    adminPubKeys,
		AdminsThreshold:    adminsThreshold,
		Cosigners:          []common.Address{common.HexToAddress("aa")},
		CosignersThreshold: 1,

		Status: &wallets.WalletStatus{},

		SettingsVersion: common.Hash{},
		Settings:        hexutil.Bytes{},
	}

	rewardEpochID := uint32(100)

	// Backup the wallet
	walletBackup, err := backup.BackupWallet(givenWallet, providerPubKeys, weights, rewardEpochID, testNode.TeeID(), chainID, uint16(normalizationParam), dataProvidersBackupThreshold)
	assert.NoError(t, err)
	assert.NotNil(t, walletBackup)

	// Add TEE signature (normally done by the TEE processor)
	signHash, err := walletBackup.TEESignHash(chainID)
	assert.NoError(t, err)
	walletBackup.TEESignature, err = testNode.Sign(signHash[:])
	assert.NoError(t, err)

	err = walletBackup.Check(chainID)
	assert.NoError(t, err)

	// Decrypt admin and provider shares
	adminKeyShares, providerKeyShares := decryptAllShares(t, walletBackup.AdminEncryptedParts, walletBackup.ProviderEncryptedParts, adminKeys, providerKeys, chainID)

	t.Run("Recovery with missing provider share should fail", func(t *testing.T) {
		recoveredWallet, err := backup.RecoverWallet(
			append(adminKeyShares, providerKeyShares[:1]...),
			&walletBackup.WalletBackupMetaData,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})

	t.Run("Recovery with missing admin share should fail", func(t *testing.T) {
		recoveredWallet, err := backup.RecoverWallet(
			append(adminKeyShares[:1], providerKeyShares...),
			&walletBackup.WalletBackupMetaData,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})

	t.Run("Recovery without admin shares should fail", func(t *testing.T) {
		recoveredWallet, err := backup.RecoverWallet(
			providerKeyShares,
			&walletBackup.WalletBackupMetaData,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})

	t.Run("Recovery without provider shares should fail", func(t *testing.T) {
		recoveredWallet, err := backup.RecoverWallet(
			adminKeyShares,
			&walletBackup.WalletBackupMetaData,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})

	t.Run("Recovery with mismatched PartialBackupID should fail", func(t *testing.T) {
		invalidAdminShare := *adminKeyShares[0]
		invalidAdminShare.PublicKey[0] ^= 0xFF

		mixedShares := []*pbackup.KeySplit{
			&invalidAdminShare,
			adminKeyShares[1],
			providerKeyShares[0],
			providerKeyShares[1],
		}

		recoveredWallet, err := backup.RecoverWallet(
			mixedShares,
			&walletBackup.WalletBackupMetaData,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})

	t.Run("Recovery with wrong admin's OwnerPublicKey should fail", func(t *testing.T) {
		invalidAdminShare := *adminKeyShares[0]

		invalidPk := adminKeyShares[0].OwnerPublicKey
		for i := range invalidPk.X {
			invalidPk.X[i] ^= 0xFF
		}
		invalidAdminShare.OwnerPublicKey = invalidPk
		invalidAdminShare.IsAdmin = true

		mixedShares := []*pbackup.KeySplit{
			&invalidAdminShare,
			adminKeyShares[1],
			providerKeyShares[0],
			providerKeyShares[1],
		}

		recoveredWallet, err := backup.RecoverWallet(
			mixedShares,
			&walletBackup.WalletBackupMetaData,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})

	t.Run("Recovery with mismatched WalletBackupID should fail", func(t *testing.T) {
		invalidBackupMetaData := walletBackup.WalletBackupMetaData
		invalidBackupMetaData.WalletID[0] ^= 0xFF

		recoveredWallet, err := backup.RecoverWallet(
			append(adminKeyShares, providerKeyShares...),
			&invalidBackupMetaData,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})

	t.Run("Recovery with adminThreshold <= 0 should fail", func(t *testing.T) {
		invalidMeta := walletBackup.WalletBackupMetaData
		invalidMeta.AdminsThreshold = 0

		recoveredWallet, err := backup.RecoverWallet(
			append(adminKeyShares, providerKeyShares...),
			&invalidMeta,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})

	t.Run("Recovery with providerThreshold <= 0 should fail", func(t *testing.T) {
		invalidMeta := walletBackup.WalletBackupMetaData
		invalidMeta.ProvidersThreshold = 0

		recoveredWallet, err := backup.RecoverWallet(
			append(adminKeyShares, providerKeyShares...),
			&invalidMeta,
		)
		assert.Error(t, err)
		require.Nil(t, recoveredWallet)
	})
}

func generateTestKeys(t *testing.T, numAdmins int, numProviders int) ([]*ecdsa.PrivateKey, []*ecdsa.PrivateKey) {
	t.Helper()
	adminKeys := make([]*ecdsa.PrivateKey, numAdmins)
	providerKeys := make([]*ecdsa.PrivateKey, numProviders)
	var err error
	for i := range numAdmins {
		adminKeys[i], err = crypto.GenerateKey()
		assert.NoError(t, err)
	}

	for i := range numProviders {
		providerKeys[i], err = crypto.GenerateKey()
		assert.NoError(t, err)
	}

	return adminKeys, providerKeys
}

func privateKeysToPublicKeys(t *testing.T, privateKeys []*ecdsa.PrivateKey) []*ecdsa.PublicKey {
	t.Helper()
	publicKeys := make([]*ecdsa.PublicKey, len(privateKeys))
	for i := range privateKeys {
		publicKeys[i] = &privateKeys[i].PublicKey
	}
	return publicKeys
}

func decryptAllShares(t *testing.T, adminEncryptedParts, providerEncryptedParts *pbackup.EncryptedShares, adminKeys, providerKeys []*ecdsa.PrivateKey, chainID uint64) ([]*pbackup.KeySplit, []*pbackup.KeySplit) {
	t.Helper()
	adminKeyShares := make([]*pbackup.KeySplit, len(adminKeys))
	providerKeyShares := make([]*pbackup.KeySplit, len(providerKeys))
	for i, k := range adminKeys {
		share, err := pbackup.DecryptSplit(adminEncryptedParts.Splits[i], k, chainID)
		assert.NoError(t, err)
		adminKeyShares[i] = share
	}

	for i, k := range providerKeys {
		share, err := pbackup.DecryptSplit(providerEncryptedParts.Splits[i], k, chainID)
		assert.NoError(t, err)
		providerKeyShares[i] = share
	}
	return adminKeyShares, providerKeyShares
}

// TestJoinKeySharesHugeThresholdDoesNotAllocate is the regression for X-1: a
// huge (attacker-controlled) threshold must not drive an eager allocation.
// JoinKeyShares should fail the share-count check, not panic or OOM. Before the
// fix, make([]ShamirShare, 0, threshold) panicked "makeslice: cap out of range"
// for MaxUint64 (and would OOM for in-range-but-multi-GB values).
func TestJoinKeySharesHugeThresholdDoesNotAllocate(t *testing.T) {
	field, fieldErr := pbackup.FieldFor(wallets.EVMType, wallets.EVMSignAlgo)
	require.NoError(t, fieldErr)

	var (
		key []byte
		err error
	)
	require.NotPanics(t, func() {
		key, err = backup.JoinKeyShares(field, nil, math.MaxUint64)
	})
	require.Error(t, err)
	require.Nil(t, key)
	require.Contains(t, err.Error(), "threshold of shares is not reached")
}
