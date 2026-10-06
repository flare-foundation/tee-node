package walletutils_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/flare-foundation/fcc-node/internal/node"
	"github.com/flare-foundation/fcc-node/internal/policy"
	"github.com/flare-foundation/fcc-node/internal/processors/instructions/walletutils"
	"github.com/flare-foundation/fcc-node/internal/testutils"
	walletstorage "github.com/flare-foundation/fcc-node/internal/wallets"
	"github.com/flare-foundation/fcc-node/internal/wallets/backup"
	"github.com/flare-foundation/fcc-node/pkg/types"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	wallets "github.com/flare-foundation/fcc-node/pkg/wallets"
	pkgbackup "github.com/flare-foundation/fcc-node/pkg/wallets/backup"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/ecies"
	"github.com/ethereum/go-ethereum/crypto/secp256k1"
	commonpolicy "github.com/flare-foundation/go-flare-common/pkg/policy"
	"github.com/flare-foundation/go-flare-common/pkg/random"
	csigning "github.com/flare-foundation/go-flare-common/pkg/signing"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
	"github.com/flare-foundation/go-flare-common/pkg/tee/structs/machinepath"
	cwallet "github.com/flare-foundation/go-flare-common/pkg/tee/structs/wallet"
	"github.com/stretchr/testify/require"
)

// walletPubKey converts an ECDSA public key to the cwallet.PublicKey
// tuple carried in KEY_DIRECT_BACKUP requests.
func walletPubKey(pub *ecdsa.PublicKey) cwallet.PublicKey {
	s := types.PubKeyToStruct(pub)
	return cwallet.PublicKey{X: s.X, Y: s.Y}
}

// * ========================== KEY GENERATE ========================== *

// keyGenerateTestSetup holds common test setup data for key generation tests
type keyGenerateTestSetup struct {
	testNode              *node.Node
	pStorage              *policy.Storage
	wStorage              *walletstorage.Storage
	walletID              common.Hash
	keyID                 uint64
	teeID                 common.Address
	adminPubKeys          []*ecdsa.PublicKey
	adminPrivKeys         []*ecdsa.PrivateKey
	adminWalletPublicKeys []cwallet.PublicKey
	cosignerPrivKeys      []*ecdsa.PrivateKey
	cosigners             []common.Address
	epochID               uint32
	processor             walletutils.Processor
}

// setupKeyGenerateTest creates a standard test environment for key generation tests
func setupKeyGenerateTest(t *testing.T) *keyGenerateTestSetup {
	t.Helper()

	testNode, pStorage, wStorage := testutils.Setup(t)

	numAdmins := 3
	adminPubKeys := make([]*ecdsa.PublicKey, numAdmins)
	adminPrivKeys := make([]*ecdsa.PrivateKey, numAdmins)
	var err error
	for i := range numAdmins {
		adminPrivKeys[i], err = crypto.GenerateKey()
		require.NoError(t, err)
		adminPubKeys[i] = &adminPrivKeys[i].PublicKey
	}
	adminWalletPublicKeys := make([]cwallet.PublicKey, len(adminPubKeys))
	for i, pubKey := range adminPubKeys {
		pk := types.PubKeyToStruct(pubKey)
		adminWalletPublicKeys[i] = cwallet.PublicKey{
			X: pk.X,
			Y: pk.Y,
		}
	}

	numCosigners := 10
	cosignerPrivKeys := make([]*ecdsa.PrivateKey, numCosigners)
	cosigners := make([]common.Address, numCosigners)
	for i := range numCosigners {
		cosignerPrivKeys[i], err = crypto.GenerateKey()
		require.NoError(t, err)
		cosigners[i] = crypto.PubkeyToAddress(cosignerPrivKeys[i].PublicKey)
	}

	numVoters, randSeed, epochID := 100, int64(12345), uint32(1)
	testutils.GenerateAndSetInitialPolicy(t, testutils.DefaultTestChainID, pStorage, numVoters, randSeed, epochID)
	require.NoError(t, err)

	return &keyGenerateTestSetup{
		testNode:              testNode,
		pStorage:              pStorage,
		wStorage:              wStorage,
		walletID:              common.HexToHash("0xabcdef"),
		keyID:                 1,
		teeID:                 testNode.TeeID(),
		adminPubKeys:          adminPubKeys,
		adminPrivKeys:         adminPrivKeys,
		adminWalletPublicKeys: adminWalletPublicKeys,
		cosignerPrivKeys:      cosignerPrivKeys,
		cosigners:             cosigners,
		epochID:               epochID,
		processor:             walletutils.NewProcessor(testNode, pStorage, wStorage),
	}
}

// buildKeyGenerateInstruction creates a key generation instruction with the given parameters
func (s *keyGenerateTestSetup) buildKeyGenerateInstruction(t *testing.T, msg cwallet.IWalletKeyManagerKeyGenerate) *instruction.DataFixed {
	t.Helper()

	originalMessageEncoded, err := abi.Arguments{cwallet.MessageArguments[op.KeyGenerate]}.Pack(msg)
	require.NoError(t, err)

	instructionID, err := random.Hash()
	require.NoError(t, err)

	return &instruction.DataFixed{
		InstructionID:          instructionID,
		TeeID:                  s.teeID,
		RewardEpochID:          s.epochID,
		OPType:                 op.Wallet.Hash(),
		OPCommand:              op.KeyGenerate.Hash(),
		OriginalMessage:        originalMessageEncoded,
		AdditionalFixedMessage: nil,
	}
}

// defaultKeyGenerateMessage creates a valid key generation message with default parameters
func (s *keyGenerateTestSetup) defaultKeyGenerateMessage() cwallet.IWalletKeyManagerKeyGenerate {
	return cwallet.IWalletKeyManagerKeyGenerate{
		TeeId:       s.teeID,
		WalletId:    s.walletID,
		KeyId:       s.keyID,
		KeyType:     wallets.XRPType,
		SigningAlgo: wallets.XRPSignAlgo,
		ConfigConstants: cwallet.IWalletKeyManagerKeyConfigConstants{
			AdminsPublicKeys:   s.adminWalletPublicKeys,
			AdminsThreshold:    uint64(len(s.adminWalletPublicKeys)),
			Cosigners:          s.cosigners,
			CosignersThreshold: uint64(len(s.cosigners)),
		},
	}
}

func TestKeyGenerate(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	response, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.NoError(t, err)

	walletExistenceProof, err := wallets.ExtractKeyExistence(response, setup.teeID, uint64(31337))
	require.NoError(t, err)

	require.Equal(t, setup.teeID, walletExistenceProof.TeeId)
	require.Equal(t, [32]byte(setup.walletID), walletExistenceProof.WalletId)
	require.Equal(t, setup.keyID, walletExistenceProof.KeyId)
	require.Equal(t, "0", walletExistenceProof.Nonce.String())
	require.Equal(t, false, walletExistenceProof.Restored)
	require.Equal(t, [32]byte(wallets.XRPSignAlgo), walletExistenceProof.SigningAlgo)
	require.Equal(t, [32]byte(wallets.XRPType), walletExistenceProof.KeyType)

	setup.wStorage.RLock()
	defer setup.wStorage.RUnlock()

	allWallets := setup.wStorage.GetWallets()
	require.Len(t, allWallets, 1)
}

func TestKeyGenerateNoCosigners(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	msg.ConfigConstants.Cosigners = []common.Address{}
	msg.ConfigConstants.CosignersThreshold = 0
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	_, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.NoError(t, err)
}

func TestKeyGenerateInvalidTeeID(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	msg.TeeId = common.HexToAddress("0x1234567890123456789012345678901234567890") // Wrong TEE ID
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	_, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "teeID does not match")
}

func TestKeyGenerateNoAdminPublicKeys(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	msg.ConfigConstants.AdminsPublicKeys = []cwallet.PublicKey{} // Empty admin keys
	msg.ConfigConstants.AdminsThreshold = 0
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	_, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no admin public keys")
}

func TestKeyGenerateUnsupportedSigningAlgo(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	msg.SigningAlgo = utils.ToHash("BLS") // Unsupported algorithm
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	_, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "signing algorithm not supported")
}

func TestKeyGenerateDuplicateWallet(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	// First generation should succeed
	response, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, response)

	// Second generation with same wallet ID and key ID should fail
	_, _, err = setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "already exists")
}

func TestKeyGenerateAfterDeleteSameWalletFails(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	generateMsg := setup.defaultKeyGenerateMessage()
	generateInstruction := setup.buildKeyGenerateInstruction(t, generateMsg)

	_, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, generateInstruction, nil, nil, nil)
	require.NoError(t, err)

	deleteMsg := cwallet.IWalletKeyManagerKeyDelete{
		TeeId:    setup.teeID,
		WalletId: setup.walletID,
		KeyId:    setup.keyID,
		Nonce:    big.NewInt(1),
	}
	deleteInstructionBuilder := &keyDeleteTestSetup{
		teeID:   setup.teeID,
		epochID: setup.epochID,
	}
	deleteInstruction := deleteInstructionBuilder.buildKeyDeleteInstruction(t, deleteMsg)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction, nil, nil, nil)
	require.NoError(t, err)

	_, _, err = setup.processor.KeyGenerate(context.Background(), types.Threshold, generateInstruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "permanent record")
}

func TestKeyGenerateThresholdExceedsAdmins(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	msg.ConfigConstants.AdminsThreshold = uint64(len(setup.adminWalletPublicKeys) + 10) // Threshold exceeds number of admins
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	_, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "admins threshold cannot be greater than the number of admins")
}

func TestKeyGenerateZeroThreshold(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	msg.ConfigConstants.AdminsThreshold = 0 // Zero threshold
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	_, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "admins threshold cannot be zero")
}

func TestKeyGenerateThresholdExceedsCosigners(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	msg := setup.defaultKeyGenerateMessage()
	msg.ConfigConstants.CosignersThreshold = uint64(len(setup.cosigners) + 10) // Threshold exceeds number of admins
	instruction := setup.buildKeyGenerateInstruction(t, msg)

	_, _, err := setup.processor.KeyGenerate(context.Background(), types.Threshold, instruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cosigners threshold cannot be greater than the number of cosigners")
}

func TestParseKeyGenerateNilData(t *testing.T) {
	instructionData := &instruction.DataFixed{
		OriginalMessage: nil,
	}

	_, err := wallets.ParseKeyGenerate(instructionData)
	require.Error(t, err)
}

func TestParseKeyGenerateEmptyData(t *testing.T) {
	instructionData := &instruction.DataFixed{
		OriginalMessage: []byte{},
	}

	_, err := wallets.ParseKeyGenerate(instructionData)
	require.Error(t, err)
}

func TestParseKeyGenerateInvalidData(t *testing.T) {
	randomData, err := random.Bytes(928)
	require.NoError(t, err)

	instructionData := &instruction.DataFixed{
		OriginalMessage: randomData,
	}

	_, err = wallets.ParseKeyGenerate(instructionData)
	require.Error(t, err)
}

// * ========================== KEY DELETE ========================== *

// keyDeleteTestSetup holds common test setup data for key deletion tests
type keyDeleteTestSetup struct {
	testNode     *node.Node
	pStorage     *policy.Storage
	wStorage     *walletstorage.Storage
	walletID     common.Hash
	keyID        uint64
	teeID        common.Address
	adminPrivKey *ecdsa.PrivateKey
	epochID      uint32
	processor    walletutils.Processor
}

// setupKeyDeleteTest creates a standard test environment for key deletion tests
func setupKeyDeleteTest(t *testing.T) *keyDeleteTestSetup {
	t.Helper()

	testNode, pStorage, wStorage := testutils.Setup(t)

	numVoters, randSeed, epochID := 50, int64(6789), uint32(3)
	testutils.GenerateAndSetInitialPolicy(t, testutils.DefaultTestChainID, pStorage, numVoters, randSeed, epochID)

	adminPrivKey, err := crypto.GenerateKey()
	require.NoError(t, err)

	walletID := common.HexToHash("0xdeadbeef")
	var keyID uint64 = 7

	// Create a mock wallet to delete
	testutils.CreateMockWallet(t, testNode, pStorage, wStorage, walletID, keyID, epochID, []*ecdsa.PrivateKey{adminPrivKey}, nil)

	return &keyDeleteTestSetup{
		testNode:     testNode,
		pStorage:     pStorage,
		wStorage:     wStorage,
		walletID:     walletID,
		keyID:        keyID,
		teeID:        testNode.TeeID(),
		adminPrivKey: adminPrivKey,
		epochID:      epochID,
		processor:    walletutils.NewProcessor(testNode, pStorage, wStorage),
	}
}

// buildKeyDeleteInstruction creates a key deletion instruction with the given parameters
func (s *keyDeleteTestSetup) buildKeyDeleteInstruction(t *testing.T, msg cwallet.IWalletKeyManagerKeyDelete) *instruction.DataFixed {
	t.Helper()

	encodedDeleteReq, err := abi.Arguments{cwallet.MessageArguments[op.KeyDelete]}.Pack(msg)
	require.NoError(t, err)

	instructionID, err := random.Hash()
	require.NoError(t, err)

	return &instruction.DataFixed{
		InstructionID:   instructionID,
		TeeID:           s.teeID,
		RewardEpochID:   s.epochID,
		OPType:          op.Wallet.Hash(),
		OPCommand:       op.KeyDelete.Hash(),
		OriginalMessage: encodedDeleteReq,
	}
}

// defaultKeyDeleteMessage creates a valid key deletion message with default parameters
func (s *keyDeleteTestSetup) defaultKeyDeleteMessage(nonce uint64) cwallet.IWalletKeyManagerKeyDelete {
	return cwallet.IWalletKeyManagerKeyDelete{
		TeeId:    s.teeID,
		WalletId: s.walletID,
		KeyId:    s.keyID,
		Nonce:    big.NewInt(int64(nonce)),
	}
}

func TestKeyDelete(t *testing.T) {
	setup := setupKeyDeleteTest(t)

	// check the nonce is zero
	nonce, err := setup.wStorage.Nonce(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
	require.NoError(t, err)
	require.Equal(t, uint64(0), nonce)

	msg := setup.defaultKeyDeleteMessage(1)
	deleteInstruction := setup.buildKeyDeleteInstruction(t, msg)

	encID, status, err := setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, status)

	var idPair wallets.KeyIDPair
	err = json.Unmarshal(encID, &idPair)
	require.NoError(t, err)

	require.Equal(t, idPair.KeyID, setup.keyID)
	require.Equal(t, idPair.WalletID, setup.walletID)

	// check that the wallet is deleted
	require.False(t, setup.wStorage.WalletExists(idPair))
	_, err = setup.wStorage.Get(idPair)
	require.Error(t, err)
	require.Equal(t, walletstorage.ErrWalletNonExistent, err)

	// check that the nonce is updated (the wallet status is persisted)
	nonce, err = setup.wStorage.Nonce(idPair)
	require.NoError(t, err)
	require.Equal(t, uint64(1), nonce)

	// reapply not possible
	resp, status, err := setup.processor.KeyDelete(context.Background(), types.End, deleteInstruction, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, resp)
	require.Nil(t, status)

	// delete already deleted key
	msg = setup.defaultKeyDeleteMessage(2)

	deleteInstruction = setup.buildKeyDeleteInstruction(t, msg)

	encID, status, err = setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction, nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, []byte("key not stored"), status)

	var idPair2 wallets.KeyIDPair
	err = json.Unmarshal(encID, &idPair2)
	require.NoError(t, err)

	require.Equal(t, idPair2.KeyID, setup.keyID)
	require.Equal(t, idPair2.WalletID, setup.walletID)

	// delete key that never existed deleted key
	msg = setup.defaultKeyDeleteMessage(2)
	msg.WalletId, err = random.Hash()
	require.NoError(t, err)

	deleteInstruction = setup.buildKeyDeleteInstruction(t, msg)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction, nil, nil, nil)
	require.Error(t, err)
}

func TestKeyDeleteEnd(t *testing.T) {
	setup := setupKeyDeleteTest(t)

	// check the nonce is zero
	nonce, err := setup.wStorage.Nonce(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
	require.NoError(t, err)
	require.Equal(t, uint64(0), nonce)

	msg := setup.defaultKeyDeleteMessage(1)
	deleteInstruction := setup.buildKeyDeleteInstruction(t, msg)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.End, deleteInstruction, nil, nil, nil)
	require.Error(t, err)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction, nil, nil, nil)
	require.NoError(t, err)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.End, deleteInstruction, nil, nil, nil)
	require.NoError(t, err)

	// nonce not used
	msg = setup.defaultKeyDeleteMessage(2)
	deleteInstruction = setup.buildKeyDeleteInstruction(t, msg)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.End, deleteInstruction, nil, nil, nil)
	require.Error(t, err)

	// nonexistent key
	msg.WalletId, err = random.Hash()
	require.NoError(t, err)

	deleteInstruction = setup.buildKeyDeleteInstruction(t, msg)
	_, _, err = setup.processor.KeyDelete(context.Background(), types.End, deleteInstruction, nil, nil, nil)
	require.Error(t, err)
}

func TestKeyDeleteInvalidNonce(t *testing.T) {
	setup := setupKeyDeleteTest(t)

	// Verify the initial nonce is 0
	idPair := wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID}
	nonce, err := setup.wStorage.Nonce(idPair)
	require.NoError(t, err)
	require.Equal(t, uint64(0), nonce)

	// Try to delete with nonce 0 (same as current) - should fail
	msg := setup.defaultKeyDeleteMessage(0)
	deleteInstruction := setup.buildKeyDeleteInstruction(t, msg)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "nonce too small")

	// Verify wallet still exists
	require.True(t, setup.wStorage.WalletExists(idPair))
}

func TestKeyDeleteTeeIDMismatch(t *testing.T) {
	setup := setupKeyDeleteTest(t)

	msg := setup.defaultKeyDeleteMessage(1)
	msg.TeeId = common.HexToAddress("0x1234567890abcdef1234567890abcdef12345678")
	deleteInstruction := setup.buildKeyDeleteInstruction(t, msg)

	_, _, err := setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match this TEE")

	// Verify wallet still exists and nonce is unchanged
	idPair := wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID}
	require.True(t, setup.wStorage.WalletExists(idPair))
	nonce, err := setup.wStorage.Nonce(idPair)
	require.NoError(t, err)
	require.Equal(t, uint64(0), nonce)
}

func TestKeyDeleteNonceTooSmall(t *testing.T) {
	setup := setupKeyDeleteTest(t)

	// Verify nonce was updated to 1
	idPair := wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID}
	nonce, err := setup.wStorage.Nonce(idPair)
	require.NoError(t, err)
	require.Equal(t, uint64(0), nonce)

	// Try to delete again with nonce 0 (same as current) - should fail
	msg2 := setup.defaultKeyDeleteMessage(0)
	deleteInstruction2 := setup.buildKeyDeleteInstruction(t, msg2)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction2, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "nonce too small")

	// Verify wallet still exists (wasn't deleted with invalid nonces)
	require.True(t, setup.wStorage.WalletExists(idPair))

	// Finally, delete with correct nonce 2 - should succeed
	msg4 := setup.defaultKeyDeleteMessage(2)
	deleteInstruction4 := setup.buildKeyDeleteInstruction(t, msg4)

	_, _, err = setup.processor.KeyDelete(context.Background(), types.Threshold, deleteInstruction4, nil, nil, nil)
	require.NoError(t, err)

	// Verify wallet is now deleted and nonce is updated
	require.False(t, setup.wStorage.WalletExists(idPair))
	nonce, err = setup.wStorage.Nonce(idPair)
	require.NoError(t, err)
	require.Equal(t, uint64(2), nonce)
}

// * ========================== KEY DATA PROVIDER RESTORE ========================== *

// keyDataProviderRestoreTestSetup holds common test setup data for key data provider restore tests
type keyDataProviderRestoreTestSetup struct {
	testNode        *node.Node
	pStorage        *policy.Storage
	wStorage        *walletstorage.Storage
	walletID        common.Hash
	keyID           uint64
	teeID           common.Address
	epochID         uint32
	adminPrivKeys   []*ecdsa.PrivateKey
	voterPrivKeys   []*ecdsa.PrivateKey
	initialPolicy   *commonpolicy.SigningPolicy
	storedWallet    *wallets.Wallet
	walletBackup    *pkgbackup.WalletBackup
	weights         []uint16
	teePubKey       *ecdsa.PublicKey
	eciesPub        *ecies.PublicKey
	processor       walletutils.Processor
	nonce           uint64
	numAdmins       int
	adminThreshold  int
	providerPubKeys []*ecdsa.PublicKey
}

// Scaled-down backup parameters: a production-size Shamir split is too slow under -race.
const (
	testNormalizationConstant  = 100
	testDataProvidersThreshold = uint64(67)
)

func setupAdminsAndProviders(
	t *testing.T,
	numAdmins int,
	pStorage *policy.Storage,
	numVoters int,
	randSeed int64,
	epochID uint32,
) (*commonpolicy.SigningPolicy, []*ecdsa.PrivateKey, []*ecdsa.PrivateKey) {
	t.Helper()

	initialPolicy, _, voterPrivKeys := testutils.GenerateAndSetInitialPolicy(t, testutils.DefaultTestChainID, pStorage, numVoters, randSeed, epochID)
	adminPrivKeys := make([]*ecdsa.PrivateKey, numAdmins)
	var err error
	for i := range adminPrivKeys {
		adminPrivKeys[i], err = crypto.GenerateKey()
		require.NoError(t, err)
	}

	return initialPolicy, adminPrivKeys, voterPrivKeys
}

func setupKeyDataProviderRestoreTest(t *testing.T) *keyDataProviderRestoreTestSetup {
	t.Helper()

	return setupKeyDataProviderRestoreTestFor(t, wallets.XRPType, wallets.XRPSignAlgo)
}

// setupKeyDataProviderRestoreTestFor is setupKeyDataProviderRestoreTest for a
// wallet of the given key type and signing algorithm.
func setupKeyDataProviderRestoreTestFor(t *testing.T, keyType, signingAlgo common.Hash) *keyDataProviderRestoreTestSetup {
	t.Helper()

	testNode, pStorage, wStorage := testutils.Setup(t)

	const (
		numVoters = 6
		randSeed  = int64(4242)
		epochID   = uint32(11)
	)

	numAdmins := 3
	initialPolicy, adminPrivKeys, voterPrivKeys := setupAdminsAndProviders(t, numAdmins, pStorage, numVoters, randSeed, epochID)

	return setupKeyDataProviderRestoreTestWithAdminsAndProviders(t, keyType, signingAlgo, numAdmins, adminPrivKeys, voterPrivKeys, testNode, pStorage, wStorage, epochID, initialPolicy)
}

// setupKeyDataProviderRestoreTest creates a standard test environment for key data provider restore tests
func setupKeyDataProviderRestoreTestWithAdminsAndProviders(
	t *testing.T,
	keyType, signingAlgo common.Hash,
	numAdmins int,
	adminPrivKeys []*ecdsa.PrivateKey,
	voterPrivKeys []*ecdsa.PrivateKey,
	testNode *node.Node,
	pStorage *policy.Storage,
	wStorage *walletstorage.Storage,
	epochID uint32,
	initialPolicy *commonpolicy.SigningPolicy,
) *keyDataProviderRestoreTestSetup {
	t.Helper()

	walletID := common.HexToHash("0xbeadfeed")
	var keyID uint64 = 3

	// Create wallet with all admins and one cosigner
	storedWalletProof := testutils.CreateMockWalletOfType(t, testNode, pStorage, wStorage, walletID, keyID, epochID,
		keyType, signingAlgo, adminPrivKeys, []*ecdsa.PrivateKey{voterPrivKeys[0]})
	_ = storedWalletProof

	idPair := wallets.KeyIDPair{WalletID: walletID, KeyID: keyID}
	storedWallet, err := wStorage.Get(idPair)
	require.NoError(t, err)

	// Simulate wallet removal prior to restore
	wStorage.Remove(idPair)

	providerPubKeys := make([]*ecdsa.PublicKey, len(voterPrivKeys))
	weights := make([]uint16, len(voterPrivKeys))
	for i := range voterPrivKeys {
		providerPubKeys[i] = &voterPrivKeys[i].PublicKey
		weights[i] = initialPolicy.Voters.VoterWeight(i)
	}

	walletBackup, err := backup.BackupWallet(
		storedWallet,
		providerPubKeys,
		weights,
		initialPolicy.RewardEpochID,
		testNode.TeeID(),
		uint64(31337),
		testNormalizationConstant,
		testDataProvidersThreshold,
	)
	require.NoError(t, err)

	teePubKey, err := types.ParsePubKey(testNode.Info().PublicKey)
	require.NoError(t, err)
	eciesPub := ecies.ImportECDSAPublic(teePubKey)

	return &keyDataProviderRestoreTestSetup{
		testNode:        testNode,
		pStorage:        pStorage,
		wStorage:        wStorage,
		walletID:        walletID,
		keyID:           keyID,
		teeID:           testNode.TeeID(),
		epochID:         epochID,
		adminPrivKeys:   adminPrivKeys,
		voterPrivKeys:   voterPrivKeys,
		initialPolicy:   initialPolicy,
		storedWallet:    storedWallet,
		walletBackup:    walletBackup,
		weights:         weights,
		teePubKey:       teePubKey,
		eciesPub:        eciesPub,
		processor:       walletutils.NewProcessor(testNode, pStorage, wStorage),
		nonce:           2,
		numAdmins:       numAdmins,
		adminThreshold:  numAdmins,
		providerPubKeys: providerPubKeys,
	}
}

// buildVariableMessages creates encrypted key split messages from provider and admin shares
func (s *keyDataProviderRestoreTestSetup) buildVariableMessages(
	t *testing.T,
	numProviders int,
	numAdmins int,
) ([]hexutil.Bytes, []common.Address) {
	t.Helper()

	require.LessOrEqual(t, numProviders, len(s.voterPrivKeys), "numProviders exceeds available voters")
	require.LessOrEqual(t, numAdmins, len(s.adminPrivKeys), "numAdmins exceeds available admins")

	isAdminAndProvider := make([]bool, len(s.adminPrivKeys)+len(s.voterPrivKeys))
	return s.buildVariableMessagesWithAdmins(t, numProviders, numAdmins, isAdminAndProvider)
}

// buildVariableMessages creates encrypted key split messages from provider and admin shares
func (s *keyDataProviderRestoreTestSetup) buildVariableMessagesWithAdmins(
	t *testing.T,
	numProviders int,
	numAdmins int,
	isAdminAndProvider []bool,
) ([]hexutil.Bytes, []common.Address) {
	t.Helper()

	require.LessOrEqual(t, numProviders, len(s.voterPrivKeys), "numProviders exceeds available voters")
	require.LessOrEqual(t, numAdmins, len(s.adminPrivKeys), "numAdmins exceeds available admins")

	variableMessages := make([]hexutil.Bytes, 0, numAdmins+numProviders)
	signers := make([]common.Address, 0, numAdmins+numProviders)

	// Add provider shares
	for i := range numProviders {
		if isAdminAndProvider[i] {
			continue
		}
		share, err := pkgbackup.DecryptSplit(s.walletBackup.ProviderEncryptedParts.Splits[i], s.voterPrivKeys[i], uint64(31337))
		require.NoError(t, err)

		var shareBytes []byte
		shareBytes, err = json.Marshal(share)
		require.NoError(t, err)
		cipher, err := ecies.Encrypt(rand.Reader, s.eciesPub, shareBytes, nil, nil)
		require.NoError(t, err)
		variableMessages = append(variableMessages, cipher)
		signers = append(signers, crypto.PubkeyToAddress(s.voterPrivKeys[i].PublicKey))
	}

	// Add admin shares
	for i := range numAdmins {
		if isAdminAndProvider[i] {
			continue
		}
		adminShare, err := pkgbackup.DecryptSplit(s.walletBackup.AdminEncryptedParts.Splits[i], s.adminPrivKeys[i], uint64(31337))
		require.NoError(t, err)
		adminShareBytes, err := json.Marshal(adminShare)
		require.NoError(t, err)
		cipher, err := ecies.Encrypt(rand.Reader, s.eciesPub, adminShareBytes, nil, nil)
		require.NoError(t, err)
		variableMessages = append(variableMessages, cipher)
		signers = append(signers, crypto.PubkeyToAddress(s.adminPrivKeys[i].PublicKey))
	}

	for i := range isAdminAndProvider {
		if !isAdminAndProvider[i] {
			continue
		}

		adminShare, err := pkgbackup.DecryptSplit(s.walletBackup.AdminEncryptedParts.Splits[i], s.adminPrivKeys[i], uint64(31337))
		require.NoError(t, err)
		providerShare, err := pkgbackup.DecryptSplit(s.walletBackup.ProviderEncryptedParts.Splits[i], s.voterPrivKeys[i], uint64(31337))
		require.NoError(t, err)

		bothShares, err := json.Marshal([2]*pkgbackup.KeySplit{adminShare, providerShare})
		require.NoError(t, err)
		cipher, err := ecies.Encrypt(rand.Reader, s.eciesPub, bothShares, nil, nil)
		require.NoError(t, err)
		variableMessages = append(variableMessages, cipher)
		signers = append(signers, crypto.PubkeyToAddress(s.adminPrivKeys[i].PublicKey))
		signers = append(signers, crypto.PubkeyToAddress(s.voterPrivKeys[i].PublicKey))
	}

	return variableMessages, signers
}

// buildDefaultRestoreRequest creates a standard restore request with default values
func (s *keyDataProviderRestoreTestSetup) buildDefaultRestoreRequest(nonce *big.Int) cwallet.IWalletBackupManagerKeyDataProviderRestore {
	backupID := s.walletBackup.WalletBackupID
	return cwallet.IWalletBackupManagerKeyDataProviderRestore{
		TeePublicKey: cwallet.PublicKey{X: s.testNode.Info().PublicKey.X, Y: s.testNode.Info().PublicKey.Y},
		BackupId: cwallet.IWalletBackupManagerBackupId{
			TeeId:         backupID.TeeID,
			WalletId:      backupID.WalletID,
			KeyId:         backupID.KeyID,
			KeyType:       backupID.KeyType,
			SigningAlgo:   backupID.SigningAlgo,
			PublicKey:     backupID.PublicKey,
			RewardEpochId: backupID.RewardEpochID,
			RandomNonce:   backupID.RandomNonce,
		},
		BackupUrl: "https://example.com/backup",
		Nonce:     nonce,
	}
}

func (s *keyDataProviderRestoreTestSetup) buildRestoreInstruction(
	t *testing.T,
	restoreReq cwallet.IWalletBackupManagerKeyDataProviderRestore,
) *instruction.DataFixed {
	t.Helper()

	encodedRestoreReq, err := abi.Arguments{cwallet.MessageArguments[op.KeyDataProviderRestore]}.Pack(restoreReq)
	require.NoError(t, err)

	metadataBytes, err := json.Marshal(s.walletBackup.WalletBackupMetaData)
	require.NoError(t, err)

	instructionID, err := random.Hash()
	require.NoError(t, err)

	// Cosigners should be admin addresses (as checked by keyDataProviderRestoreCheck)
	adminAddresses := make([]common.Address, len(s.adminPrivKeys))
	for i, adminPrivKey := range s.adminPrivKeys {
		adminAddresses[i] = crypto.PubkeyToAddress(adminPrivKey.PublicKey)
	}

	return &instruction.DataFixed{
		InstructionID:          instructionID,
		TeeID:                  s.teeID,
		RewardEpochID:          s.epochID,
		OPType:                 op.Wallet.Hash(),
		OPCommand:              op.KeyDataProviderRestore.Hash(),
		OriginalMessage:        encodedRestoreReq,
		AdditionalFixedMessage: metadataBytes,
		Cosigners:              adminAddresses,
		CosignersThreshold:     s.walletBackup.AdminsThreshold,
	}
}

// buildVariableMessagesWithInvalidSignature creates messages with one invalid signature
func (s *keyDataProviderRestoreTestSetup) buildVariableMessagesWithInvalidSignature(
	t *testing.T,
	numProviders int,
	numAdmins int,
	invalidIndex int,
) ([]hexutil.Bytes, []common.Address) {
	t.Helper()

	variableMessages, signers := s.buildVariableMessages(t, numProviders, numAdmins)

	// Corrupt the signature of the share at invalidIndex
	if invalidIndex < len(variableMessages) {
		// Decrypt, corrupt signature, re-encrypt
		var share *pkgbackup.KeySplit

		if invalidIndex < numProviders {
			var err error
			share, err = pkgbackup.DecryptSplit(s.walletBackup.ProviderEncryptedParts.Splits[invalidIndex], s.voterPrivKeys[invalidIndex], uint64(31337))
			require.NoError(t, err)
		} else {
			adminIndex := invalidIndex - numProviders
			var err error
			share, err = pkgbackup.DecryptSplit(s.walletBackup.AdminEncryptedParts.Splits[adminIndex], s.adminPrivKeys[adminIndex], uint64(31337))
			require.NoError(t, err)
		}

		// Corrupt the signature
		share.Signature[0] ^= 0xFF
		share.Signature[1] ^= 0xFF

		shareBytes, err := json.Marshal(share)
		require.NoError(t, err)
		cipher, err := ecies.Encrypt(rand.Reader, s.eciesPub, shareBytes, nil, nil)
		require.NoError(t, err)
		variableMessages[invalidIndex] = cipher
	}

	return variableMessages, signers
}

func TestKeyDataProviderRestore(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	// Use all providers (6) and all admins (3)
	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	resp, status, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotNil(t, status)

	proof, err := wallets.ExtractKeyExistence(resp, setup.teeID, uint64(31337))
	require.NoError(t, err)
	require.Equal(t, [32]byte(setup.walletID), proof.WalletId)
	require.Equal(t, setup.keyID, proof.KeyId)
	require.True(t, proof.Restored)
	require.Equal(t, big.NewInt(int64(setup.nonce)).Uint64(), proof.Nonce.Uint64())

	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))
	require.Empty(t, restoreStatus.ErrorLogs)
	require.Empty(t, restoreStatus.ErrorPositions)

	idPair := wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID}
	restoredWallet, err := setup.wStorage.Get(idPair)
	require.NoError(t, err)
	require.True(t, restoredWallet.Restored)
	nonce, err := setup.wStorage.Nonce(idPair)
	require.NoError(t, err)
	require.Equal(t, setup.nonce, nonce)

	resp, endStatus, err := setup.processor.KeyDataProviderRestore(context.Background(), types.End, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)
	require.Nil(t, resp)
	require.Equal(t, status, endStatus)
}

// A bitcoin wallet restores from shares to the same seed.
func TestKeyDataProviderRestoreBitcoinWallet(t *testing.T) {
	setup := setupKeyDataProviderRestoreTestFor(t, wallets.BTCType, wallets.BTCSignAlgo)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))
	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	resp, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)

	proof, err := wallets.ExtractKeyExistence(resp, setup.teeID, uint64(31337))
	require.NoError(t, err)
	require.True(t, proof.Restored)

	published, err := setup.storedWallet.PubKey()
	require.NoError(t, err)
	require.Equal(t, published, proof.PublicKey, "the restored key publishes a different extended key")

	restored, err := setup.wStorage.Get(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
	require.NoError(t, err)
	require.Equal(t, setup.storedWallet.PrivateKey, restored.PrivateKey, "the restored seed differs from the backed-up one")

	// The restored wallet signs as the original.
	msg := []byte("after restore")
	sig, err := restored.Sign(msg)
	require.NoError(t, err)
	require.NoError(t, wallets.VerifySignature(msg, sig, published, wallets.BTCSignAlgo))
}

func TestKeyDataProviderRestoreAdminThresholdNotMet(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), setup.adminThreshold-1)

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "threshold of shares is not reached")
}

func TestKeyDataProviderRestoreProviderThresholdNotMet(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	// longest provider prefix whose normalized weight stays below the threshold
	providerParts := setup.walletBackup.ProviderEncryptedParts
	weightAccum := uint64(0)
	numProvidersUnderThreshold := 0
	for _, w := range providerParts.Weights {
		if weightAccum+uint64(w) >= providerParts.Threshold {
			break
		}
		weightAccum += uint64(w)
		numProvidersUnderThreshold++
	}

	variableMessages, signers := setup.buildVariableMessages(t, numProvidersUnderThreshold, len(setup.adminPrivKeys))

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "threshold of shares is not reached")
}

func TestKeyDataProviderRestoreWalletAlreadyExists(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	// First, restore the wallet successfully
	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))
	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)

	// Try to restore the same wallet again
	_, _, err = setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "wallet with given wallet-key id already exists")
}

func TestKeyDataProviderRestoreWalletDoesNotExistEndPhase(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	// Build restore instruction but don't execute Threshold phase
	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))
	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	// Try to call End phase without having called Threshold phase first
	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.End, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "wallet does not exists")
}

func TestKeyDataProviderRestoreInvalidSignatureOnKeySplitEnoughValidShares(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	// Invlaidate the first provider's signature
	variableMessages, signers := setup.buildVariableMessagesWithInvalidSignature(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys), 0)

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	resp, status, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)

	// The function should succeed, but should track the error in status
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotNil(t, status)

	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))
	// Should have exactly one error logged (for the invalid signature at position 0)
	require.Len(t, restoreStatus.ErrorLogs, 1)
	require.Len(t, restoreStatus.ErrorPositions, 1)
	require.Contains(t, restoreStatus.ErrorPositions, 0)
	// The error should be logged (could be signature verification or recovery failure)
	require.NotEmpty(t, restoreStatus.ErrorLogs[0])

	// Verify wallet was successfully restored
	idPair := wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID}
	restoredWallet, err := setup.wStorage.Get(idPair)
	require.NoError(t, err)
	require.True(t, restoredWallet.Restored)
}

func TestKeyDataProviderRestoreInvalidSignatureOnKeySplitNotEnoughValidShares(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	providerParts := setup.walletBackup.ProviderEncryptedParts
	weightAccum := uint64(0)
	minProvidersNeeded := 0
	for _, w := range providerParts.Weights {
		weightAccum += uint64(w)
		minProvidersNeeded++
		if weightAccum >= providerParts.Threshold {
			break
		}
	}

	// Use the minimum providers and all admins, then invalidate the LAST provider's signature,
	// leaving minProvidersNeeded-1 valid providers, which is below threshold
	variableMessages, signers := setup.buildVariableMessagesWithInvalidSignature(t, minProvidersNeeded, len(setup.adminPrivKeys), minProvidersNeeded-1)

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)

	// The function should fail because we don't have enough valid shares after removing the invalid one
	require.Error(t, err)
	require.True(t,
		strings.Contains(err.Error(), "threshold") ||
			strings.Contains(err.Error(), "shares"),
		"Expected threshold or shares error, got: %s", err.Error())

	// Verify wallet was NOT restored
	idPair := wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID}
	exists := setup.wStorage.WalletExists(idPair)
	require.False(t, exists)
}

func TestKeyDataProviderRestorePublicKeyMismatch(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	// Build messages first with valid backup
	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	// Now replace the public key in the backup metadata (after building
	// messages) with another valid key, so the format check passes.
	otherKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	setup.walletBackup.PublicKey = types.PubKeyToBytes(&otherKey.PublicKey)

	// Manually build instruction with corrupted metadata
	backupID := setup.walletBackup.WalletBackupID
	restoreReq := cwallet.IWalletBackupManagerKeyDataProviderRestore{
		TeePublicKey: cwallet.PublicKey{X: setup.testNode.Info().PublicKey.X, Y: setup.testNode.Info().PublicKey.Y},
		BackupId: cwallet.IWalletBackupManagerBackupId{
			TeeId:         backupID.TeeID,
			WalletId:      backupID.WalletID,
			KeyId:         backupID.KeyID,
			KeyType:       [32]byte(backupID.KeyType),
			SigningAlgo:   [32]byte(backupID.SigningAlgo),
			PublicKey:     backupID.PublicKey,
			RewardEpochId: backupID.RewardEpochID,
			RandomNonce:   backupID.RandomNonce,
		},
		BackupUrl: "https://example.com/backup",
		Nonce:     big.NewInt(int64(setup.nonce)),
	}

	restoreInstruction := setup.buildRestoreInstruction(t, restoreReq)

	_, _, err = setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	// Corrupting the metadata public key causes validation errors during key reconstruction
	// The error could be "shares should not be empty", "private key reconstruction error", or similar
	require.True(t,
		err.Error() == "shares should not be empty" ||
			err.Error() == "private key reconstruction error: final result does not match address" ||
			strings.Contains(err.Error(), "reconstruction") ||
			strings.Contains(err.Error(), "shares"),
		"Expected reconstruction or validation error, got: %s", err.Error())
}

func TestKeyDataProviderRestoreDuplicateAdminPublicKeys(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	// Build messages first with valid backup metadata.
	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	// Now duplicate the first admin pubkey in the metadata that will be
	// shipped in AdditionalFixedMessage. The keys themselves are still valid
	// on-curve, so PubKeysToAddresses will succeed — only the duplicate
	// detection added in keyRestoreDataCheck should trip.
	require.GreaterOrEqual(t, len(setup.walletBackup.AdminsPublicKeys), 1)
	setup.walletBackup.AdminsPublicKeys = append(
		setup.walletBackup.AdminsPublicKeys,
		setup.walletBackup.AdminsPublicKeys[0],
	)

	restoreReq := setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce)))
	restoreInstruction := setup.buildRestoreInstruction(t, restoreReq)

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate admin addresses")
}

func TestKeyDataProviderRestoreDuplicateKeySplits(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	// Duplicate the first provider's message
	variableMessages = append(variableMessages, variableMessages[0])
	signers = append(signers, signers[0])

	restoreReq := setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce)))
	restoreInstruction := setup.buildRestoreInstruction(t, restoreReq)

	// Should succeed but log an error about duplicate
	_, status, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)

	require.NotNil(t, status)
	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))

	// Should have at least one error about duplicate
	require.NotEmpty(t, restoreStatus.ErrorLogs)
	require.NotEmpty(t, restoreStatus.ErrorPositions)

	// One of the errors should mention "duplicate"
	foundDuplicate := false
	for _, errLog := range restoreStatus.ErrorLogs {
		if strings.Contains(errLog, "duplicate") {
			foundDuplicate = true
			break
		}
	}

	require.True(t, foundDuplicate, "Expected duplicate error in logs")
}

func TestKeyDataProviderRestoreDecryptionFailure(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))
	// Corrupt the first provider's message
	for i := range 10 {
		variableMessages[0][i] ^= 0xFF
	}

	restoreReq := setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce)))
	restoreInstruction := setup.buildRestoreInstruction(t, restoreReq)

	_, status, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)

	require.NoError(t, err)

	// should track the decryption error
	require.NotNil(t, status)
	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))
	require.NotEmpty(t, restoreStatus.ErrorLogs)
	require.NotEmpty(t, restoreStatus.ErrorPositions)
	require.Contains(t, restoreStatus.ErrorPositions, 0)
}

// TestKeyDataProviderRestoreGarbageMessagesFailClosed verifies that messages
// which are not valid re-encrypted key splits contribute nothing: without any
// valid shares the restore fails at reconstruction. Signer-set membership is
// enforced by the instruction pipeline, not by this processor.
func TestKeyDataProviderRestoreGarbageMessagesFailClosed(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	signers := make([]common.Address, 3)
	variableMessages := make([]hexutil.Bytes, 3)
	for i := range 3 {
		privKey, err := crypto.GenerateKey()
		require.NoError(t, err)
		signers[i] = crypto.PubkeyToAddress(privKey.PublicKey)

		cipher, err := ecies.Encrypt(rand.Reader, setup.eciesPub, []byte("unauthorized data"), nil, nil)
		require.NoError(t, err)
		variableMessages[i] = cipher
	}

	restoreReq := setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce)))
	restoreInstruction := setup.buildRestoreInstruction(t, restoreReq)

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "shares should not be empty")
	require.False(t, setup.wStorage.WalletExists(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID}))
}

func TestKeyDataProviderRestoreInvalidBackupIdTeeID(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	// Create restore request with invalid TEE ID
	restoreReq := setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce)))
	restoreReq.BackupId.TeeId = common.HexToAddress("0x1234567890123456789012345678901234567890")

	restoreInstruction := setup.buildRestoreInstruction(t, restoreReq)

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Equal(t, err.Error(), "wallet ids do not match")
}

func TestKeyDataProviderRestoreInvalidTeeID(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	// Generator point (not the valid TEE Public Key)
	gx := secp256k1.S256().Gx.Bytes()
	gy := secp256k1.S256().Gy.Bytes()

	// Create restore request with invalid TEE ID
	backupID := setup.walletBackup.WalletBackupID
	restoreReq := cwallet.IWalletBackupManagerKeyDataProviderRestore{
		TeePublicKey: cwallet.PublicKey{X: [32]byte(gx), Y: [32]byte(gy)},
		BackupId: cwallet.IWalletBackupManagerBackupId{
			TeeId:         backupID.TeeID,
			WalletId:      backupID.WalletID,
			KeyId:         backupID.KeyID,
			KeyType:       [32]byte(backupID.KeyType),
			SigningAlgo:   [32]byte(backupID.SigningAlgo),
			PublicKey:     backupID.PublicKey,
			RewardEpochId: backupID.RewardEpochID,
			RandomNonce:   backupID.RandomNonce,
		},
		BackupUrl: "https://example.com/backup",
		Nonce:     big.NewInt(int64(setup.nonce)),
	}

	restoreInstruction := setup.buildRestoreInstruction(t, restoreReq)

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Equal(t, err.Error(), "teeID does not match given public key")
}

func TestKeyDataProviderRestoreUnsupportedSigningAlgorithm(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	// Create restore request with unsupported signing algorithm
	restoreReq := setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce)))
	restoreReq.BackupId.SigningAlgo = utils.ToHash("BLS-12-381")

	restoreInstruction := setup.buildRestoreInstruction(t, restoreReq)

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "signing algorithm not supported")
}

func TestKeyDataProviderRestoreWithProviderAsAdmin(t *testing.T) {
	testNode, pStorage, wStorage := testutils.Setup(t)

	const (
		numVoters = 6
		randSeed  = int64(4242)
		epochID   = uint32(11)
	)

	numAdmins := 3
	initialPolicy, adminPrivKeys, voterPrivKeys := setupAdminsAndProviders(t, numAdmins, pStorage, numVoters, randSeed, epochID)

	// Make the first provider an admin
	adminPrivKeys[0] = voterPrivKeys[0]

	setup := setupKeyDataProviderRestoreTestWithAdminsAndProviders(t, wallets.XRPType, wallets.XRPSignAlgo, numAdmins, adminPrivKeys, voterPrivKeys, testNode, pStorage, wStorage, epochID, initialPolicy)

	// Use all providers (6) and all admins (3)
	isAdminAndProvider := make([]bool, len(setup.voterPrivKeys))
	isAdminAndProvider[0] = true
	variableMessages, signers := setup.buildVariableMessagesWithAdmins(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys), isAdminAndProvider)

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	resp, status, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotNil(t, status)

	proof, err := wallets.ExtractKeyExistence(resp, setup.teeID, uint64(31337))
	require.NoError(t, err)
	require.Equal(t, [32]byte(setup.walletID), proof.WalletId)
	require.Equal(t, setup.keyID, proof.KeyId)
	require.True(t, proof.Restored)
	require.Equal(t, big.NewInt(int64(setup.nonce)).Uint64(), proof.Nonce.Uint64())

	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))
	require.Empty(t, restoreStatus.ErrorLogs)
	require.Empty(t, restoreStatus.ErrorPositions)

	idPair := wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID}
	restoredWallet, err := setup.wStorage.Get(idPair)
	require.NoError(t, err)
	require.True(t, restoredWallet.Restored)
	nonce, err := setup.wStorage.Nonce(idPair)
	require.NoError(t, err)
	require.Equal(t, setup.nonce, nonce)

	resp, endStatus, err := setup.processor.KeyDataProviderRestore(context.Background(), types.End, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)
	require.Nil(t, resp)
	require.Equal(t, status, endStatus)
}

// TestKeyDataProviderRestoreWithoutBackupEpochPolicy verifies that a node that
// never held the signing policy of the backup's reward epoch (e.g. it joined
// later) can still restore: provider participation is enforced by the
// wallet-signed key splits and the Shamir thresholds, not by historical policy
// membership.
func TestKeyDataProviderRestoreWithoutBackupEpochPolicy(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))
	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	restoreProcessor := walletutils.NewProcessor(setup.testNode, policy.InitializeStorage(), setup.wStorage)

	resp, status, err := restoreProcessor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotNil(t, status)

	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))
	require.Empty(t, restoreStatus.ErrorLogs)

	restoredWallet, err := setup.wStorage.Get(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
	require.NoError(t, err)
	require.True(t, restoredWallet.Restored)
}

// TestKeyDataProviderRestoreCourierSubmission verifies the courier model:
// valid re-encrypted shares are the restore credential, regardless of which
// signer addresses carry them. Signer-set membership is the pipeline's job.
func TestKeyDataProviderRestoreCourierSubmission(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, _ := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	foreignSigners := make([]common.Address, len(variableMessages))
	for i := range foreignSigners {
		privKey, err := crypto.GenerateKey()
		require.NoError(t, err)
		foreignSigners[i] = crypto.PubkeyToAddress(privKey.PublicKey)
	}

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	resp, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, foreignSigners, nil)
	require.NoError(t, err)
	require.NotNil(t, resp)

	restoredWallet, err := setup.wStorage.Get(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
	require.NoError(t, err)
	require.True(t, restoredWallet.Restored)
}

// TestKeyDataProviderRestoreTamperedIsAdminFlag verifies that the IsAdmin flag
// used to classify splits is covered by the wallet-key signature: a flipped
// flag invalidates the split, which is logged and skipped.
func TestKeyDataProviderRestoreTamperedIsAdminFlag(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	share, err := pkgbackup.DecryptSplit(setup.walletBackup.ProviderEncryptedParts.Splits[0], setup.voterPrivKeys[0], uint64(31337))
	require.NoError(t, err)
	share.IsAdmin = true
	shareBytes, err := json.Marshal(share)
	require.NoError(t, err)
	cipher, err := ecies.Encrypt(rand.Reader, setup.eciesPub, shareBytes, nil, nil)
	require.NoError(t, err)
	variableMessages[0] = cipher

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, status, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)

	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))
	require.Len(t, restoreStatus.ErrorPositions, 1)
	require.Contains(t, restoreStatus.ErrorPositions, 0)

	// The remaining shares still meet the thresholds.
	restoredWallet, err := setup.wStorage.Get(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
	require.NoError(t, err)
	require.True(t, restoredWallet.Restored)
}

// TestKeyDataProviderRestoreCosignerBinding pins the cosigner-to-admin binding
// that the instruction pipeline's cosigner-threshold check relies on: with the
// backup-epoch signer check removed, this binding is what enforces the admin
// threshold on the signer set.
func TestKeyDataProviderRestoreCosignerBinding(t *testing.T) {
	t.Run("missing cosigner", func(t *testing.T) {
		setup := setupKeyDataProviderRestoreTest(t)
		variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))
		restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))
		restoreInstruction.Cosigners = restoreInstruction.Cosigners[:len(restoreInstruction.Cosigners)-1]

		_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "number of provided cosigners does not match")
	})

	t.Run("mismatched threshold", func(t *testing.T) {
		setup := setupKeyDataProviderRestoreTest(t)
		variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))
		restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))
		restoreInstruction.CosignersThreshold--

		_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "threshold of provided cosigners does not match")
	})
}

// TestKeyDataProviderRestoreSingleSplitInArrayForm verifies that a single
// split wrapped in a JSON array is accepted alongside the bare-object form.
func TestKeyDataProviderRestoreSingleSplitInArrayForm(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	share, err := pkgbackup.DecryptSplit(setup.walletBackup.ProviderEncryptedParts.Splits[0], setup.voterPrivKeys[0], uint64(31337))
	require.NoError(t, err)
	arrayBytes, err := json.Marshal([]*pkgbackup.KeySplit{share})
	require.NoError(t, err)
	cipher, err := ecies.Encrypt(rand.Reader, setup.eciesPub, arrayBytes, nil, nil)
	require.NoError(t, err)
	variableMessages[0] = cipher

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, status, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)

	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))
	require.Empty(t, restoreStatus.ErrorLogs)

	restoredWallet, err := setup.wStorage.Get(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
	require.NoError(t, err)
	require.True(t, restoredWallet.Restored)
}

// TestKeyDataProviderRestoreTooManySplitsInMessage verifies the per-message
// split cap: a message carrying more than maxKeySplitsPerMessage splits is
// rejected as a whole (logged and skipped).
func TestKeyDataProviderRestoreTooManySplitsInMessage(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	oversized := make([]*pkgbackup.KeySplit, 3)
	for i := range oversized {
		var err error
		oversized[i], err = pkgbackup.DecryptSplit(setup.walletBackup.ProviderEncryptedParts.Splits[i], setup.voterPrivKeys[i], uint64(31337))
		require.NoError(t, err)
	}
	oversizedBytes, err := json.Marshal(oversized)
	require.NoError(t, err)
	cipher, err := ecies.Encrypt(rand.Reader, setup.eciesPub, oversizedBytes, nil, nil)
	require.NoError(t, err)
	variableMessages = append(variableMessages, cipher)
	signers = append(signers, signers[0])

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, status, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.NoError(t, err)

	var restoreStatus wallets.KeyDataProviderRestoreResultStatus
	require.NoError(t, json.Unmarshal(status, &restoreStatus))
	require.Len(t, restoreStatus.ErrorPositions, 1)
	require.Contains(t, restoreStatus.ErrorPositions, len(variableMessages)-1)

	restoredWallet, err := setup.wStorage.Get(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
	require.NoError(t, err)
	require.True(t, restoredWallet.Restored)
}

// TestKeyDataProviderRestoreFutureBackupEpoch verifies the sanity bound on the
// backup's reward epoch: more than one epoch ahead of the instruction's
// (quorum-signed) reward epoch is rejected, while exactly one epoch ahead —
// a backup taken under a newer policy than the instruction's epoch — is
// accepted. There is no lower bound: old backups stay restorable.
func TestKeyDataProviderRestoreFutureBackupEpoch(t *testing.T) {
	t.Run("more than one epoch ahead rejected", func(t *testing.T) {
		setup := setupKeyDataProviderRestoreTest(t)

		// Stamp the backup id two epochs ahead of the instruction's epoch. The
		// bound fires before share processing, so no messages are needed.
		setup.walletBackup.RewardEpochID = setup.epochID + 2

		restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

		_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, nil, nil, nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "is in the future of instruction reward epoch")
	})

	t.Run("one epoch ahead accepted", func(t *testing.T) {
		setup := setupKeyDataProviderRestoreTest(t)

		futureBackup, err := backup.BackupWallet(
			setup.storedWallet,
			setup.providerPubKeys,
			setup.weights,
			setup.epochID+1,
			setup.testNode.TeeID(),
			uint64(31337),
			testNormalizationConstant,
			testDataProvidersThreshold,
		)
		require.NoError(t, err)
		setup.walletBackup = futureBackup

		variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))
		restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

		resp, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
		require.NoError(t, err)
		require.NotNil(t, resp)

		restoredWallet, err := setup.wStorage.Get(wallets.KeyIDPair{WalletID: setup.walletID, KeyID: setup.keyID})
		require.NoError(t, err)
		require.True(t, restoredWallet.Restored)
	})
}

// * ========================== KEY DIRECT BACKUP ========================== *

// installSingleMachinePath stores a single (source -> destinations) machine
// path on n at the given nonce.
func installSingleMachinePath(t *testing.T, n *node.Node, source common.Address, destinations []common.Address, nonce uint64) {
	t.Helper()
	require.NoError(t, n.SetMachinePathList([]machinepath.IMachinePathManagerMachinePath{{
		SourceTeeIds:      []common.Address{source},
		DestinationTeeIds: destinations,
	}}, nonce))
}

// buildKeyDirectBackupInstruction encodes a KEY_DIRECT_BACKUP request and
// wraps it in an instruction.DataFixed. machinePathListNonce is
// parameterised so tests can drive freshness checks.
func (s *keyGenerateTestSetup) buildKeyDirectBackupInstruction(
	t *testing.T,
	destinationPubKey *ecdsa.PublicKey,
	machinePathListNonce uint64,
) *instruction.DataFixed {
	t.Helper()

	req := cwallet.IWalletBackupManagerKeyDirectBackup{
		SourceTeeId:             s.teeID,
		WalletId:                s.walletID,
		KeyId:                   s.keyID,
		DestinationTeePublicKey: walletPubKey(destinationPubKey),
		MachinePathListNonce:    new(big.Int).SetUint64(machinePathListNonce),
	}

	encoded, err := abi.Arguments{cwallet.MessageArguments[op.KeyDirectBackup]}.Pack(req)
	require.NoError(t, err)

	instructionID, err := random.Hash()
	require.NoError(t, err)

	return &instruction.DataFixed{
		InstructionID:          instructionID,
		TeeID:                  s.teeID,
		RewardEpochID:          s.epochID,
		OPType:                 op.Wallet.Hash(),
		OPCommand:              op.KeyDirectBackup.Hash(),
		OriginalMessage:        encoded,
		AdditionalFixedMessage: nil,
	}
}

// generateAndStoreKey provisions a wallet via KeyGenerate and returns its
// KeyIDPair.
func (s *keyGenerateTestSetup) generateAndStoreKey(t *testing.T, signingAlgo, keyType common.Hash) wallets.KeyIDPair {
	t.Helper()

	msg := s.defaultKeyGenerateMessage()
	msg.SigningAlgo = signingAlgo
	msg.KeyType = keyType
	inst := s.buildKeyGenerateInstruction(t, msg)
	_, _, err := s.processor.KeyGenerate(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.NoError(t, err)
	return wallets.KeyIDPair{WalletID: s.walletID, KeyID: s.keyID}
}

// directBackupKeys are the key kinds the direct backup and restore happy
// paths run with.
var directBackupKeys = []struct {
	name        string
	signingAlgo common.Hash
	keyType     common.Hash
}{
	{"EVM", wallets.EVMSignAlgo, wallets.EVMType},
	{"BTC", wallets.BTCSignAlgo, wallets.TestBTCType},
}

func TestKeyDirectBackupHappyPath(t *testing.T) {
	for _, c := range directBackupKeys {
		t.Run(c.name, func(t *testing.T) {
			setup := setupKeyGenerateTest(t)
			id := setup.generateAndStoreKey(t, c.signingAlgo, c.keyType)

			destinationPriv, err := crypto.GenerateKey()
			require.NoError(t, err)
			destinationAddr := crypto.PubkeyToAddress(destinationPriv.PublicKey)

			installSingleMachinePath(t, setup.testNode, setup.testNode.TeeID(), []common.Address{destinationAddr}, 1)

			inst := setup.buildKeyDirectBackupInstruction(t, &destinationPriv.PublicKey, 1)
			envelopeBytes, status, err := setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
			require.NoError(t, err)
			require.Nil(t, status)
			require.NotEmpty(t, envelopeBytes)

			// The envelope is plaintext, so parse it directly.
			var envelope types.SignedKeyDirectBackup
			require.NoError(t, json.Unmarshal(envelopeBytes, &envelope))
			envelopeSignHash, err := csigning.NewPayload(csigning.TEEKeyDirectBackup, 31337, crypto.Keccak256Hash(envelope.Payload)).Hash()
			require.NoError(t, err)
			require.NoError(t, utils.VerifySignature(envelopeSignHash[:], envelope.TEESignature, setup.teeID))

			var payload pkgbackup.KeyDirectBackupPayload
			require.NoError(t, json.Unmarshal(envelope.Payload, &payload))
			require.Equal(t, setup.teeID, payload.BackupID.TeeID)
			require.Equal(t, id.WalletID, payload.BackupID.WalletID)
			require.Equal(t, id.KeyID, payload.BackupID.KeyID)
			require.Equal(t, c.signingAlgo, payload.BackupID.SigningAlgo)
			require.Equal(t, c.keyType, payload.BackupID.KeyType)
			require.NotEmpty(t, payload.BackupID.PublicKey)
			require.NotEqual(t, common.Hash{}, payload.BackupID.RandomNonce)
			require.NotEmpty(t, payload.EncryptedPrivateKey)

			// Only EncryptedPrivateKey is encrypted; decrypting it with the
			// destination's ECIES key must yield the source wallet's private key.
			destinationECIES, err := utils.ECDSAPrivKeyToECIES(destinationPriv)
			require.NoError(t, err)
			decryptedKey, err := destinationECIES.Decrypt(payload.EncryptedPrivateKey, nil, nil)
			require.NoError(t, err)

			setup.wStorage.RLock()
			stored, err := setup.wStorage.Get(id)
			setup.wStorage.RUnlock()
			require.NoError(t, err)
			require.Equal(t, stored.PrivateKey, decryptedKey)

			// BackupID names the wallet's published key.
			published, err := stored.PubKey()
			require.NoError(t, err)
			require.Equal(t, hexutil.Bytes(published), payload.BackupID.PublicKey)
		})
	}
}

func TestKeyDirectBackupSelfNotOnSourceList(t *testing.T) {
	setup := setupKeyGenerateTest(t)
	setup.generateAndStoreKey(t, wallets.EVMSignAlgo, wallets.EVMType)

	destinationPriv, err := crypto.GenerateKey()
	require.NoError(t, err)

	// Some unrelated TEE is on the source list — this node is not.
	other := common.HexToAddress("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
	installSingleMachinePath(t, setup.testNode, other, nil, 1)

	inst := setup.buildKeyDirectBackupInstruction(t, &destinationPriv.PublicKey, 1)
	_, _, err = setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no machine path authorizes")
}

func TestKeyDirectBackupSourceListEmpty(t *testing.T) {
	setup := setupKeyGenerateTest(t)
	setup.generateAndStoreKey(t, wallets.EVMSignAlgo, wallets.EVMType)

	destinationPriv, err := crypto.GenerateKey()
	require.NoError(t, err)

	inst := setup.buildKeyDirectBackupInstruction(t, &destinationPriv.PublicKey, 0)
	_, _, err = setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no machine path authorizes")
}

func TestKeyDirectBackupDestinationNotOnDestinationList(t *testing.T) {
	setup := setupKeyGenerateTest(t)
	setup.generateAndStoreKey(t, wallets.EVMSignAlgo, wallets.EVMType)

	destinationPriv, err := crypto.GenerateKey()
	require.NoError(t, err)

	// Source list contains self, but destination list does NOT contain
	// the destination — some unrelated address sits there instead.
	other := common.HexToAddress("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
	installSingleMachinePath(t, setup.testNode, setup.testNode.TeeID(), []common.Address{other}, 1)

	inst := setup.buildKeyDirectBackupInstruction(t, &destinationPriv.PublicKey, 1)
	_, _, err = setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no machine path authorizes")
}

func TestKeyDirectBackupWrongSourceTeeId(t *testing.T) {
	setup := setupKeyGenerateTest(t)
	setup.generateAndStoreKey(t, wallets.EVMSignAlgo, wallets.EVMType)

	destinationPriv, err := crypto.GenerateKey()
	require.NoError(t, err)
	installSingleMachinePath(t, setup.testNode, setup.testNode.TeeID(),
		[]common.Address{crypto.PubkeyToAddress(destinationPriv.PublicKey)}, 1)

	wrongTee := common.HexToAddress("0x1234567890123456789012345678901234567890")
	req := cwallet.IWalletBackupManagerKeyDirectBackup{
		SourceTeeId:             wrongTee,
		WalletId:                setup.walletID,
		KeyId:                   setup.keyID,
		DestinationTeePublicKey: walletPubKey(&destinationPriv.PublicKey),
		MachinePathListNonce:    big.NewInt(1),
	}
	encoded, err := abi.Arguments{cwallet.MessageArguments[op.KeyDirectBackup]}.Pack(req)
	require.NoError(t, err)
	instructionID, err := random.Hash()
	require.NoError(t, err)
	inst := &instruction.DataFixed{
		InstructionID:   instructionID,
		TeeID:           wrongTee,
		RewardEpochID:   setup.epochID,
		OPType:          op.Wallet.Hash(),
		OPCommand:       op.KeyDirectBackup.Hash(),
		OriginalMessage: encoded,
	}

	_, _, err = setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "requested sourceTeeId does not match")
}

func TestKeyDirectBackupMachinePathListNonceMismatch(t *testing.T) {
	setup := setupKeyGenerateTest(t)
	setup.generateAndStoreKey(t, wallets.EVMSignAlgo, wallets.EVMType)

	destinationPriv, err := crypto.GenerateKey()
	require.NoError(t, err)
	installSingleMachinePath(t, setup.testNode, setup.testNode.TeeID(),
		[]common.Address{crypto.PubkeyToAddress(destinationPriv.PublicKey)}, 5)

	// Instruction claims path-list nonce 3 but node currently holds 5.
	inst := setup.buildKeyDirectBackupInstruction(t, &destinationPriv.PublicKey, 3)
	_, _, err = setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "machine-path-list nonce mismatch")
}

func TestKeyDirectBackupWalletMissing(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	destinationPriv, err := crypto.GenerateKey()
	require.NoError(t, err)
	installSingleMachinePath(t, setup.testNode, setup.testNode.TeeID(),
		[]common.Address{crypto.PubkeyToAddress(destinationPriv.PublicKey)}, 1)

	inst := setup.buildKeyDirectBackupInstruction(t, &destinationPriv.PublicKey, 1)
	_, _, err = setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
}

func TestKeyDirectBackupInvalidPubKey(t *testing.T) {
	setup := setupKeyGenerateTest(t)
	setup.generateAndStoreKey(t, wallets.EVMSignAlgo, wallets.EVMType)
	installSingleMachinePath(t, setup.testNode, setup.testNode.TeeID(), nil, 1)

	req := cwallet.IWalletBackupManagerKeyDirectBackup{
		SourceTeeId: setup.teeID,
		WalletId:    setup.walletID,
		KeyId:       setup.keyID,
		DestinationTeePublicKey: cwallet.PublicKey{
			X: [32]byte{0x01},
			Y: [32]byte{0x02},
		},
		MachinePathListNonce: big.NewInt(1),
	}
	encoded, err := abi.Arguments{cwallet.MessageArguments[op.KeyDirectBackup]}.Pack(req)
	require.NoError(t, err)

	instructionID, err := random.Hash()
	require.NoError(t, err)
	inst := &instruction.DataFixed{
		InstructionID:   instructionID,
		TeeID:           setup.teeID,
		RewardEpochID:   setup.epochID,
		OPType:          op.Wallet.Hash(),
		OPCommand:       op.KeyDirectBackup.Hash(),
		OriginalMessage: encoded,
	}

	_, _, err = setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid public key bytes")
}

func TestKeyDirectBackupUnsupportedSigningAlgo(t *testing.T) {
	setup := setupKeyGenerateTest(t)

	destinationPriv, err := crypto.GenerateKey()
	require.NoError(t, err)
	destinationAddr := crypto.PubkeyToAddress(destinationPriv.PublicKey)
	installSingleMachinePath(t, setup.testNode, setup.testNode.TeeID(),
		[]common.Address{destinationAddr}, 1)

	// Inject a wallet whose SigningAlgo is not in wallets.Algos so the
	// handler's algorithm check fires. We bypass KeyGenerate to avoid its
	// own algo validation.
	badAlgo := utils.ToHash("test-non-secp256k1-algo")
	badWalletID := common.HexToHash("0xbad1")
	badKeyID := uint64(7)
	setup.wStorage.Lock()
	require.NoError(t, setup.wStorage.Store(&wallets.Wallet{
		WalletID:    badWalletID,
		KeyID:       badKeyID,
		PrivateKey:  make([]byte, 32),
		KeyType:     wallets.EVMType,
		SigningAlgo: badAlgo,
		Status:      &wallets.WalletStatus{Nonce: 0},
	}))
	setup.wStorage.Unlock()

	req := cwallet.IWalletBackupManagerKeyDirectBackup{
		SourceTeeId:             setup.teeID,
		WalletId:                badWalletID,
		KeyId:                   badKeyID,
		DestinationTeePublicKey: walletPubKey(&destinationPriv.PublicKey),
		MachinePathListNonce:    big.NewInt(1),
	}
	encoded, err := abi.Arguments{cwallet.MessageArguments[op.KeyDirectBackup]}.Pack(req)
	require.NoError(t, err)
	instructionID, err := random.Hash()
	require.NoError(t, err)
	inst := &instruction.DataFixed{
		InstructionID:   instructionID,
		TeeID:           setup.teeID,
		RewardEpochID:   setup.epochID,
		OPType:          op.Wallet.Hash(),
		OPCommand:       op.KeyDirectBackup.Hash(),
		OriginalMessage: encoded,
	}

	_, _, err = setup.processor.KeyDirectBackup(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported signing algorithm")
}

// * ========================== KEY DIRECT RESTORE ========================== *

// stubWalletNode is a test implementation of node.WalletNode backed by an
// explicit ECDSA key, giving tests control over both the private and
// public halves of the destination's identity.
type stubWalletNode struct {
	privKey *ecdsa.PrivateKey
	addr    common.Address
	paths   []machinepath.IMachinePathManagerMachinePath
	nonce   uint64
}

func newStubWalletNode(t *testing.T) *stubWalletNode {
	t.Helper()

	pk, err := crypto.GenerateKey()
	require.NoError(t, err)
	return &stubWalletNode{
		privKey: pk,
		addr:    crypto.PubkeyToAddress(pk.PublicKey),
	}
}

func (s *stubWalletNode) TeeID() common.Address { return s.addr }

func (s *stubWalletNode) Info() node.Info {
	return node.Info{
		TeeID:   s.addr,
		ChainID: 31337,
	}
}

func (s *stubWalletNode) ChainID() (uint64, error) {
	return 31337, nil
}

func (s *stubWalletNode) Sign(hash []byte) ([]byte, error) {
	return utils.Sign(hash, s.privKey)
}

func (s *stubWalletNode) Decrypt(ciphertext []byte) ([]byte, error) {
	priv, err := utils.ECDSAPrivKeyToECIES(s.privKey)
	if err != nil {
		return nil, err
	}
	return priv.Decrypt(ciphertext, nil, nil)
}

func (s *stubWalletNode) MachinePaths() ([]machinepath.IMachinePathManagerMachinePath, uint64) {
	out := make([]machinepath.IMachinePathManagerMachinePath, len(s.paths))
	for i, p := range s.paths {
		out[i] = machinepath.IMachinePathManagerMachinePath{
			SourceTeeIds:      append([]common.Address(nil), p.SourceTeeIds...),
			DestinationTeeIds: append([]common.Address(nil), p.DestinationTeeIds...),
		}
	}
	return out, s.nonce
}

// directRestoreFixture bundles the source-side state and a destination
// processor primed to consume the envelope produced by the source.
type directRestoreFixture struct {
	sourceSetup     *keyGenerateTestSetup
	destination     *stubWalletNode
	destStorage     *walletstorage.Storage
	destProc        walletutils.Processor
	envelope        []byte
	payloadBackupID wallets.WalletBackupID
	id              wallets.KeyIDPair
}

// setupDirectRestoreFixture provisions a source TEE with an EVM wallet, runs
// KEY_DIRECT_BACKUP for a freshly-generated destination stub, and
// returns the resulting fixture.
func setupDirectRestoreFixture(t *testing.T) *directRestoreFixture {
	t.Helper()
	return setupDirectRestoreFixtureFor(t, wallets.EVMSignAlgo, wallets.EVMType)
}

// setupDirectRestoreFixtureFor is setupDirectRestoreFixture for a wallet of
// the given signing algorithm and key type.
func setupDirectRestoreFixtureFor(t *testing.T, signingAlgo, keyType common.Hash) *directRestoreFixture {
	t.Helper()

	sourceSetup := setupKeyGenerateTest(t)
	sourceSetup.generateAndStoreKey(t, signingAlgo, keyType)

	destination := newStubWalletNode(t)

	// Source's list: itself as source, the destination as destination.
	installSingleMachinePath(t, sourceSetup.testNode, sourceSetup.testNode.TeeID(),
		[]common.Address{destination.addr}, 1)

	// Destination's path list mirrors the source's so the destination
	// also authorizes the direction.
	destination.paths = []machinepath.IMachinePathManagerMachinePath{{
		SourceTeeIds:      []common.Address{sourceSetup.testNode.TeeID()},
		DestinationTeeIds: []common.Address{destination.addr},
	}}
	destination.nonce = 1

	backupInst := sourceSetup.buildKeyDirectBackupInstruction(t, &destination.privKey.PublicKey, 1)
	envelopeBytes, _, err := sourceSetup.processor.KeyDirectBackup(context.Background(), types.Threshold, backupInst, nil, nil, nil)
	require.NoError(t, err)
	require.NotEmpty(t, envelopeBytes)

	// Parse the envelope so the restore helper can mirror its BackupID
	// verbatim into the instruction (otherwise the
	// matchesInstructionBackupId cross-check rejects).
	var env types.SignedKeyDirectBackup
	require.NoError(t, json.Unmarshal(envelopeBytes, &env))
	var payload pkgbackup.KeyDirectBackupPayload
	require.NoError(t, json.Unmarshal(env.Payload, &payload))

	destStorage := walletstorage.InitializeStorage()
	destProc := walletutils.NewProcessor(destination, sourceSetup.pStorage, destStorage)

	return &directRestoreFixture{
		sourceSetup:     sourceSetup,
		destination:     destination,
		destStorage:     destStorage,
		destProc:        destProc,
		envelope:        envelopeBytes,
		payloadBackupID: payload.BackupID,
		id:              wallets.KeyIDPair{WalletID: sourceSetup.walletID, KeyID: sourceSetup.keyID},
	}
}

// walletBackupIDToABI converts a WalletBackupID to the
// IWalletBackupManagerBackupId ABI tuple used by the restore request.
func walletBackupIDToABI(id wallets.WalletBackupID) cwallet.IWalletBackupManagerBackupId {
	return cwallet.IWalletBackupManagerBackupId{
		TeeId:         id.TeeID,
		WalletId:      id.WalletID,
		KeyId:         id.KeyID,
		KeyType:       id.KeyType,
		SigningAlgo:   id.SigningAlgo,
		PublicKey:     append([]byte(nil), id.PublicKey...),
		RewardEpochId: id.RewardEpochID,
		RandomNonce:   id.RandomNonce,
	}
}

// restoreInstructionOpts collects the fields a restore instruction
// builder may override per test.
type restoreInstructionOpts struct {
	destinationTeeID     common.Address
	sourceTeeID          common.Address
	backupID             cwallet.IWalletBackupManagerBackupId
	destinationNonce     uint64
	machinePathListNonce uint64
	epochID              uint32
	envelope             []byte
}

// buildKeyDirectRestoreInstruction encodes a KEY_DIRECT_RESTORE request
// with the supplied options and attaches the envelope as
// AdditionalFixedMessage.
func buildKeyDirectRestoreInstruction(t *testing.T, opts restoreInstructionOpts) *instruction.DataFixed {
	t.Helper()

	instructionID, err := random.Hash()
	require.NoError(t, err)

	req := cwallet.IWalletBackupManagerKeyDirectRestore{
		SourceTeeId:          opts.sourceTeeID,
		SourceProxyUrl:       "test-proxy",
		BackupId:             opts.backupID,
		BackupInstructionId:  instructionID,
		DestinationNonce:     new(big.Int).SetUint64(opts.destinationNonce),
		MachinePathListNonce: new(big.Int).SetUint64(opts.machinePathListNonce),
	}
	encoded, err := abi.Arguments{cwallet.MessageArguments[op.KeyDirectRestore]}.Pack(req)
	require.NoError(t, err)

	return &instruction.DataFixed{
		InstructionID:          instructionID,
		TeeID:                  opts.destinationTeeID,
		RewardEpochID:          opts.epochID,
		OPType:                 op.Wallet.Hash(),
		OPCommand:              op.KeyDirectRestore.Hash(),
		OriginalMessage:        encoded,
		AdditionalFixedMessage: opts.envelope,
	}
}

// defaultRestoreOpts returns options preconfigured to match the fixture's
// happy-path values. Tests override individual fields to drive negative
// cases.
func (fx *directRestoreFixture) defaultRestoreOpts() restoreInstructionOpts {
	return restoreInstructionOpts{
		destinationTeeID:     fx.destination.addr,
		sourceTeeID:          fx.sourceSetup.testNode.TeeID(),
		backupID:             walletBackupIDToABI(fx.payloadBackupID),
		destinationNonce:     1,
		machinePathListNonce: 1,
		epochID:              fx.sourceSetup.epochID,
		envelope:             fx.envelope,
	}
}

func TestKeyDirectRestoreHappyPath(t *testing.T) {
	for _, c := range directBackupKeys {
		t.Run(c.name, func(t *testing.T) {
			fx := setupDirectRestoreFixtureFor(t, c.signingAlgo, c.keyType)

			inst := buildKeyDirectRestoreInstruction(t, fx.defaultRestoreOpts())

			resp, status, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
			require.NoError(t, err)
			require.Nil(t, status)
			require.NotNil(t, resp)

			proof, err := wallets.ExtractKeyExistence(resp, fx.destination.addr, uint64(31337))
			require.NoError(t, err)
			require.Equal(t, [32]byte(fx.id.WalletID), proof.WalletId)
			require.Equal(t, fx.id.KeyID, proof.KeyId)
			require.True(t, proof.Restored)

			fx.destStorage.RLock()
			stored, err := fx.destStorage.Get(fx.id)
			fx.destStorage.RUnlock()
			require.NoError(t, err)
			require.True(t, stored.Restored)

			fx.sourceSetup.wStorage.RLock()
			sourceWallet, err := fx.sourceSetup.wStorage.Get(fx.id)
			fx.sourceSetup.wStorage.RUnlock()
			require.NoError(t, err)
			require.Equal(t, sourceWallet.PrivateKey, stored.PrivateKey)
			sourcePub, err := sourceWallet.PubKey()
			require.NoError(t, err)
			require.Equal(t, sourcePub, proof.PublicKey, "the restored key does not publish the source's key")

			gotNonce, err := fx.destStorage.Nonce(fx.id)
			require.NoError(t, err)
			require.Equal(t, uint64(1), gotNonce)
		})
	}
}

func TestKeyDirectRestoreSignatureMismatch(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	// Flip a byte in the TEE signature and re-marshal; restore must
	// reject before reaching Decrypt.
	var envelope types.SignedKeyDirectBackup
	require.NoError(t, json.Unmarshal(fx.envelope, &envelope))
	envelope.TEESignature[0] ^= 0x01
	tampered, err := json.Marshal(envelope)
	require.NoError(t, err)

	opts := fx.defaultRestoreOpts()
	opts.envelope = tampered
	inst := buildKeyDirectRestoreInstruction(t, opts)

	_, _, err = fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
}

func TestKeyDirectRestoreIdentityMismatch(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	// Instruction's BackupId.WalletId is altered, so it no longer matches
	// the BackupID encoded inside the source-signed payload. The handler
	// must reject before storing the wallet.
	opts := fx.defaultRestoreOpts()
	opts.backupID.WalletId = common.HexToHash("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
	inst := buildKeyDirectRestoreInstruction(t, opts)

	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "payload BackupID does not match instruction BackupId")
}

func TestKeyDirectRestoreBackupIdSourceMismatch(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	// Instruction's BackupId.teeId no longer matches the top-level
	// sourceTeeId — the early identity check rejects.
	opts := fx.defaultRestoreOpts()
	opts.backupID.TeeId = common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	inst := buildKeyDirectRestoreInstruction(t, opts)

	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "BackupId.teeId does not match sourceTeeId")
}

func TestKeyDirectRestoreSourceNotOnSourceList(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	// No path contains the source TEE on its source side.
	fx.destination.paths = []machinepath.IMachinePathManagerMachinePath{{
		SourceTeeIds:      []common.Address{common.HexToAddress("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")},
		DestinationTeeIds: []common.Address{fx.destination.addr},
	}}

	inst := buildKeyDirectRestoreInstruction(t, fx.defaultRestoreOpts())

	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no machine path authorizes")
}

func TestKeyDirectRestoreMissingEnvelope(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	opts := fx.defaultRestoreOpts()
	opts.envelope = nil
	inst := buildKeyDirectRestoreInstruction(t, opts)

	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "backup envelope missing")
}

func TestKeyDirectRestoreSelfNotOnDestinationList(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	// No path contains this TEE on its destination side.
	fx.destination.paths = []machinepath.IMachinePathManagerMachinePath{{
		SourceTeeIds:      []common.Address{fx.sourceSetup.testNode.TeeID()},
		DestinationTeeIds: []common.Address{common.HexToAddress("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")},
	}}

	inst := buildKeyDirectRestoreInstruction(t, fx.defaultRestoreOpts())

	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no machine path authorizes")
}

func TestKeyDirectRestoreCannotDecrypt(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	// Mint a second envelope by driving the source backup handler with a
	// stranger's public key as the destination. The source TEE signs it
	// legitimately, but EncryptedPrivateKey is bound to the stranger's
	// key — so the real destination's Decrypt step must fail.
	stranger, err := crypto.GenerateKey()
	require.NoError(t, err)
	strangerAddr := crypto.PubkeyToAddress(stranger.PublicKey)

	// Add the stranger to the source's destination list (bump path-list
	// nonce to 2), and mirror the bump on the destination so the
	// freshness check still passes.
	installSingleMachinePath(t, fx.sourceSetup.testNode, fx.sourceSetup.testNode.TeeID(),
		[]common.Address{strangerAddr}, 2)
	fx.destination.paths = []machinepath.IMachinePathManagerMachinePath{{
		SourceTeeIds:      []common.Address{fx.sourceSetup.testNode.TeeID()},
		DestinationTeeIds: []common.Address{fx.destination.addr, strangerAddr},
	}}
	fx.destination.nonce = 2

	// Build the backup instruction by hand so we can drive the
	// destination-targeted-at-stranger scenario directly.
	misdirectedReq := cwallet.IWalletBackupManagerKeyDirectBackup{
		SourceTeeId:             fx.sourceSetup.teeID,
		WalletId:                fx.sourceSetup.walletID,
		KeyId:                   fx.sourceSetup.keyID,
		DestinationTeePublicKey: walletPubKey(&stranger.PublicKey),
		MachinePathListNonce:    big.NewInt(2),
	}
	encoded, err := abi.Arguments{cwallet.MessageArguments[op.KeyDirectBackup]}.Pack(misdirectedReq)
	require.NoError(t, err)
	instructionID, err := random.Hash()
	require.NoError(t, err)
	misdirectedInst := &instruction.DataFixed{
		InstructionID:   instructionID,
		TeeID:           fx.sourceSetup.teeID,
		RewardEpochID:   fx.sourceSetup.epochID,
		OPType:          op.Wallet.Hash(),
		OPCommand:       op.KeyDirectBackup.Hash(),
		OriginalMessage: encoded,
	}
	misdirected, _, err := fx.sourceSetup.processor.KeyDirectBackup(context.Background(), types.Threshold, misdirectedInst, nil, nil, nil)
	require.NoError(t, err)

	// Pull the BackupID actually minted by the source so the restore
	// instruction's BackupId matches.
	var env types.SignedKeyDirectBackup
	require.NoError(t, json.Unmarshal(misdirected, &env))
	var payload pkgbackup.KeyDirectBackupPayload
	require.NoError(t, json.Unmarshal(env.Payload, &payload))

	opts := fx.defaultRestoreOpts()
	opts.envelope = misdirected
	opts.backupID = walletBackupIDToABI(payload.BackupID)
	opts.machinePathListNonce = 2
	inst := buildKeyDirectRestoreInstruction(t, opts)

	_, _, err = fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
}

func TestKeyDirectRestoreReplayRejected(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	inst := buildKeyDirectRestoreInstruction(t, fx.defaultRestoreOpts())
	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.NoError(t, err)

	fx.destStorage.Lock()
	fx.destStorage.Remove(fx.id)
	fx.destStorage.Unlock()

	replay := buildKeyDirectRestoreInstruction(t, fx.defaultRestoreOpts())
	_, _, err = fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, replay, nil, nil, nil)
	require.Error(t, err)
}

func TestKeyDirectRestoreStaleMachinePathListNonce(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	// The destination's view of the machine-path-list nonce is rolled
	// back below the value carried in the instruction. The handler must
	// reject before storing.
	fx.destination.nonce = 0

	inst := buildKeyDirectRestoreInstruction(t, fx.defaultRestoreOpts())

	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "stale node state: instruction machine-path-list nonce")
}

func TestKeyDirectRestoreStaleRewardEpoch(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	// Advance the destination's active signing policy two epochs past
	// the one the payload was minted under (the handler accepts
	// payload.epoch and payload.epoch+1 only).
	nextEpochID := fx.sourceSetup.epochID + 2
	nextPolicy := testutils.GenerateRandomPolicyData(t, nextEpochID, fx.sourceSetup.cosigners, int64(99))
	require.NoError(t, fx.sourceSetup.pStorage.SetActiveSigningPolicy(nextPolicy))

	opts := fx.defaultRestoreOpts()
	opts.epochID = nextEpochID
	inst := buildKeyDirectRestoreInstruction(t, opts)

	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "stale backup: restore reward epoch")
}

func TestKeyDirectRestoreEndSubmissionTag(t *testing.T) {
	fx := setupDirectRestoreFixture(t)

	inst := buildKeyDirectRestoreInstruction(t, fx.defaultRestoreOpts())

	_, _, err := fx.destProc.KeyDirectRestore(context.Background(), types.Threshold, inst, nil, nil, nil)
	require.NoError(t, err)

	resp, status, err := fx.destProc.KeyDirectRestore(context.Background(), types.End, inst, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, resp)
	require.Nil(t, status)

	fx.destStorage.Lock()
	fx.destStorage.Remove(fx.id)
	fx.destStorage.Unlock()

	_, _, err = fx.destProc.KeyDirectRestore(context.Background(), types.End, inst, nil, nil, nil)
	require.Error(t, err)
}

// TestKeyDataProviderRestoreDuplicateCosigners covers a backup whose metadata
// carries a cosigner list with a repeated address. The list is installed
// verbatim on the restored wallet, and a duplicate makes the key unusable
// because CheckThresholds rejects duplicate cosigner lists on every later
// signing instruction.
func TestKeyDataProviderRestoreDuplicateCosigners(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	dup := common.HexToAddress("0xaa")
	setup.walletBackup.Cosigners = []common.Address{dup, dup}
	setup.walletBackup.CosignersThreshold = 1

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate cosigner addresses")
}

// TestKeyDataProviderRestoreUnreachableCosignersThreshold covers a backup whose
// metadata demands more cosigner signatures than it lists cosigners. Restoring
// it would produce a key whose cosigner gate can never be satisfied.
func TestKeyDataProviderRestoreUnreachableCosignersThreshold(t *testing.T) {
	setup := setupKeyDataProviderRestoreTest(t)

	variableMessages, signers := setup.buildVariableMessages(t, len(setup.voterPrivKeys), len(setup.adminPrivKeys))

	setup.walletBackup.CosignersThreshold =
		uint64(len(setup.walletBackup.Cosigners)) + 1

	restoreInstruction := setup.buildRestoreInstruction(t, setup.buildDefaultRestoreRequest(big.NewInt(int64(setup.nonce))))

	_, _, err := setup.processor.KeyDataProviderRestore(context.Background(), types.Threshold, restoreInstruction, variableMessages, signers, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cosigners threshold is greater than the number of cosigners")
}
