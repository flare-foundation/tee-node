package signutils_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/flare-foundation/fcc-node/internal/node"
	"github.com/flare-foundation/fcc-node/internal/processors/instructions/signutils"
	"github.com/flare-foundation/fcc-node/internal/settings"
	"github.com/flare-foundation/fcc-node/internal/testutils"
	walletstorage "github.com/flare-foundation/fcc-node/internal/wallets"
	"github.com/flare-foundation/fcc-node/pkg/types"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	wallets "github.com/flare-foundation/fcc-node/pkg/wallets"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/go-flare-common/pkg/abicoder"
	"github.com/flare-foundation/go-flare-common/pkg/btc/batch"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/random"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
	"github.com/flare-foundation/go-flare-common/pkg/tee/structs/walletpayments"
	"github.com/flare-foundation/go-flare-common/pkg/xrpl/address"
	"github.com/flare-foundation/go-flare-common/pkg/xrpl/signing"
	"github.com/flare-foundation/go-flare-common/pkg/xrpl/signing/secp256k1"
	"github.com/flare-foundation/go-flare-common/pkg/xrpl/signing/signer"
	"github.com/stretchr/testify/require"
)

var mockWalletID = common.HexToHash("0xabcdef")
var mockKeyID = uint64(1)

func TestSignXRPLPaymentTransaction(t *testing.T) {
	testNode, pStorage, wStorage := testutils.Setup(t)

	numVoters, randSeed, epochID := 100, int64(12345), uint32(1)
	_, _, privKeys := testutils.GenerateAndSetInitialPolicy(t, testutils.DefaultTestChainID, pStorage, numVoters, randSeed, epochID)

	testutils.CreateMockWallet(t, testNode, pStorage, wStorage, mockWalletID, mockKeyID, epochID, []*ecdsa.PrivateKey{privKeys[0]}, nil)

	instructionID, err := random.Hash()
	require.NoError(t, err)
	iDataFixed := instruction.DataFixed{
		InstructionID: instructionID,
		TeeID:         testNode.TeeID(),
		RewardEpochID: epochID,
		OPType:        op.XRP.Hash(),
		OPCommand:     op.Pay.Hash(),
		OriginalMessage: testutils.BuildMockPaymentOriginalMessage(
			t, mockWalletID, testNode.TeeID(), mockKeyID, 1000000000, 1000, []byte{0x27, 0x10, 0x00, 0x00}, "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
		),
		AdditionalFixedMessage: nil,
	}

	proc := signutils.NewProcessor(testNode, wStorage, nil)

	t.Run("sign XRP payment", func(t *testing.T) {
		_, _, err = proc.SignXRPLPayment(context.Background(), types.End, &iDataFixed, nil, nil, nil) // using types.End to skip posting to proxy
		require.NoError(t, err, "response")
	})

	// Nullification is triggered by a negative-BIPS fee schedule entry (0xFFFF).
	// The lib's nullify path produces an AccountSet transaction signed by the
	// sender; the recipient field is unused but still has to pass the
	// PaymentTxFromInstruction sender != recipient precondition. The zero-account
	// recipient is deliberate: it is refused on every try except a nullify. MaxFee must
	// be at least 10000 so the schedule's |BIPS|/10000 scaling lands on a
	// nonzero drop count (the lib rejects a zero-Fee AccountSet).
	iDataFixed.OriginalMessage = testutils.BuildMockPaymentOriginalMessage(
		t, mockWalletID, testNode.TeeID(), mockKeyID, 0, 10000, []byte{0xFF, 0xFF, 0x00, 0x00}, "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "rrrrrrrrrrrrrrrrrrrrrhoLvTp",
	)
	t.Run("nullify XRP payment", func(t *testing.T) {
		_, _, err = proc.SignXRPLPayment(context.Background(), types.End, &iDataFixed, nil, nil, nil) // using types.End to skip posting to proxy
		require.NoError(t, err, "response")
	})
}

// signTestSetup provides common setup and helpers for signing tests
type signTestSetup struct {
	testNode  *node.Node
	wStorage  *walletstorage.Storage
	teeID     common.Address
	walletID  common.Hash
	epochID   uint32
	processor signutils.Processor
}

func setupSignTest(t *testing.T) *signTestSetup {
	t.Helper()

	testNode, _, wStorage := testutils.Setup(t)

	return &signTestSetup{
		testNode:  testNode,
		wStorage:  wStorage,
		teeID:     testNode.TeeID(),
		walletID:  common.HexToHash("0xfeedface"),
		epochID:   1,
		processor: signutils.NewProcessor(testNode, wStorage, nil),
	}
}

// createWallet stores a wallet with provided parameters in storage
func (s *signTestSetup) createWallet(t *testing.T, keyID uint64, keyType, algo common.Hash, cosigners []common.Address, cosignersThreshold uint64) *wallets.Wallet {
	t.Helper()

	sk, err := wallets.GenerateKey(algo)
	require.NoError(t, err)

	wal := &wallets.Wallet{
		WalletID:           s.walletID,
		KeyID:              keyID,
		PrivateKey:         sk,
		KeyType:            keyType,
		SigningAlgo:        algo,
		Restored:           false,
		AdminPublicKeys:    []*ecdsa.PublicKey{},
		AdminsThreshold:    0,
		Cosigners:          cosigners,
		CosignersThreshold: cosignersThreshold,
		SettingsVersion:    common.Hash{},
		Settings:           []byte{},
		Status:             &wallets.WalletStatus{Nonce: 0, StatusCode: 0},
	}

	s.wStorage.Lock()
	defer s.wStorage.Unlock()

	err = s.wStorage.Store(wal)
	require.NoError(t, err)
	return wal
}

// buildXRPLPayment creates an instruction.DataFixed using provided tee/key pairs and cosigner data.
// If feeSchedule is nil, a single-entry 100%-of-MaxFee schedule with no delay is used.
func (s *signTestSetup) buildXRPLPayment(t *testing.T, teeKeyPairs []walletpayments.TeeIdKeyIdPair, cosigners []common.Address, cosignerThreshold uint64, feeSchedule []byte) *instruction.DataFixed {
	t.Helper()
	return s.buildXRPLPaymentTo(t, "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe", teeKeyPairs, cosigners, cosignerThreshold, feeSchedule)
}

// buildXRPLPaymentTo is buildXRPLPayment with an explicit recipient
// address, so callers can exercise classic (r...) and X-address (X.../T...) forms.
func (s *signTestSetup) buildXRPLPaymentTo(t *testing.T, recipient string, teeKeyPairs []walletpayments.TeeIdKeyIdPair, cosigners []common.Address, cosignerThreshold uint64, feeSchedule []byte) *instruction.DataFixed {
	t.Helper()

	if feeSchedule == nil {
		feeSchedule = []byte{0x27, 0x10, 0x00, 0x00} // 100% of MaxFee, 0s delay
	}

	msg := walletpayments.IPaymentsPaymentInstructionMessage{
		WalletId:         s.walletID,
		TeeIdKeyIdPairs:  teeKeyPairs,
		SenderAddress:    "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
		RecipientAddress: recipient,
		Amount:           big.NewInt(1000000000),
		MaxFee:           big.NewInt(1000),
		FeeSchedule:      feeSchedule,
		PaymentReference: [32]byte{},
		Nonce:            uint64(0),
	}

	enc, err := abi.Arguments{walletpayments.MessageArguments[op.Pay]}.Pack(msg)
	require.NoError(t, err)

	instructionID, err := random.Hash()
	require.NoError(t, err)

	return &instruction.DataFixed{
		InstructionID:          instructionID,
		TeeID:                  s.teeID,
		RewardEpochID:          s.epochID,
		OPType:                 op.XRP.Hash(),
		OPCommand:              op.Pay.Hash(),
		OriginalMessage:        enc,
		AdditionalFixedMessage: nil,
		Cosigners:              cosigners,
		CosignersThreshold:     cosignerThreshold,
	}
}

// startMockResultServer creates an httptest server that captures ActionResponse
// POSTs to /result and returns them on the channel. The server is cleaned up
// automatically when the test ends.
func startMockResultServer(t *testing.T) (*settings.ProxyURLMutex, <-chan *types.ActionResponse) {
	t.Helper()
	ch := make(chan *types.ActionResponse, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var resp types.ActionResponse
		require.NoError(t, json.NewDecoder(r.Body).Decode(&resp))
		ch <- &resp
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	proxyMux := &settings.ProxyURLMutex{}
	proxyMux.URL = srv.URL
	return proxyMux, ch
}

// xrplSignersCountFromResponse returns the number of signers in the last transaction
// of the goroutine-posted response (a JSON array of XRPL transactions).
func xrplSignersCountFromResponse(t *testing.T, resp *types.ActionResponse) int {
	t.Helper()
	var txs types.XRPSignResponse
	require.NoError(t, json.Unmarshal(resp.Result.Data, &txs))
	if len(txs) == 0 {
		return 0
	}
	signers, ok := txs[len(txs)-1]["Signers"].([]any)
	if !ok {
		return 0
	}
	return len(signers)
}

// requireValidXRPLSignatures asserts that every signer entry in every transaction
// carries a cryptographically valid XRPL multisig signature.
func requireValidXRPLSignatures(t *testing.T, txs types.XRPSignResponse) {
	t.Helper()
	for i, tx := range txs {
		signersAny, ok := tx["Signers"].([]any)
		require.True(t, ok, "tx[%d] must have a Signers field", i)
		require.NotEmpty(t, signersAny, "tx[%d] must have at least one signer", i)
		for j, signerAny := range signersAny {
			signerMap, ok := signerAny.(map[string]any)
			require.True(t, ok, "tx[%d] signer[%d] must be a map", i, j)
			s, err := signer.Parse(signerMap)
			require.NoError(t, err, "tx[%d] signer[%d] parse failed", i, j)
			valid, err := signing.ValidateMultiSig(tx, s)
			require.NoError(t, err, "tx[%d] signer[%d] validation error", i, j)
			require.True(t, valid, "tx[%d] signer[%d] has invalid signature", i, j)
		}
	}
}

// requireXRPLSignedByWallets asserts that every wallet's XRPL address appears as a
// signer in every transaction in txs.
func requireXRPLSignedByWallets(t *testing.T, txs types.XRPSignResponse, wals []*wallets.Wallet) {
	t.Helper()
	expectedAddrs := make([]string, len(wals))
	for i, wal := range wals {
		prv := wallets.ToECDSAUnsafe(wal.PrivateKey)
		expectedAddrs[i] = secp256k1.PrvToAddress(prv)
	}
	for i, tx := range txs {
		signersAny, ok := tx["Signers"].([]any)
		require.True(t, ok, "tx[%d] must have a Signers field", i)
		found := make(map[string]bool)
		for _, signerAny := range signersAny {
			signerMap, ok := signerAny.(map[string]any)
			if !ok {
				continue
			}
			s, err := signer.Parse(signerMap)
			if err != nil {
				continue
			}
			found[s.Account] = true
		}
		for _, addr := range expectedAddrs {
			require.True(t, found[addr], "tx[%d]: expected signer %s not found in Signers", i, addr)
		}
	}
}

// Basic XRP Payment Signing Success
func TestSignXRPLBasicSuccess(t *testing.T) {
	setup := setupSignTest(t)
	wal := setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)

	proxyMux, responses := startMockResultServer(t)
	proc := signutils.NewProcessor(setup.testNode, setup.wStorage, proxyMux)
	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, nil)

	result, status, err := proc.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, status)
	require.Equal(t, []byte{}, result)

	select {
	case resp := <-responses:
		require.GreaterOrEqual(t, xrplSignersCountFromResponse(t, resp), 1)
		var txs types.XRPSignResponse
		require.NoError(t, json.Unmarshal(resp.Result.Data, &txs))
		requireValidXRPLSignatures(t, txs)
		requireXRPLSignedByWallets(t, txs, []*wallets.Wallet{wal})
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for goroutine to post signed transaction")
	}
}

// Payment to an X-address must resolve to the classic Destination plus the
// embedded DestinationTag, and the signatures must remain valid over the
// resulting tagged transaction.
func TestSignXRPLPaymentToXAddress(t *testing.T) {
	setup := setupSignTest(t)
	wal := setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)

	const classicRecipient = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe"
	const destinationTag = uint32(13371337)
	tag := destinationTag
	xRecipient, err := address.ClassicToX(classicRecipient, &tag, false)
	require.NoError(t, err)
	require.NotEqual(t, classicRecipient, xRecipient, "sanity: X-address must differ from the classic form")

	proxyMux, responses := startMockResultServer(t)
	proc := signutils.NewProcessor(setup.testNode, setup.wStorage, proxyMux)
	instr := setup.buildXRPLPaymentTo(t, xRecipient,
		[]walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, nil)

	_, _, err = proc.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.NoError(t, err)

	select {
	case resp := <-responses:
		var txs types.XRPSignResponse
		require.NoError(t, json.Unmarshal(resp.Result.Data, &txs))
		require.NotEmpty(t, txs)
		for i, tx := range txs {
			require.Equal(t, classicRecipient, tx["Destination"],
				"tx[%d]: X-address must be resolved to its classic Destination", i)
			// DestinationTag survives JSON encoding as a number (float64 once decoded).
			require.Equal(t, float64(destinationTag), tx["DestinationTag"],
				"tx[%d]: DestinationTag must equal the tag embedded in the X-address", i)
		}
		requireValidXRPLSignatures(t, txs)
		requireXRPLSignedByWallets(t, txs, []*wallets.Wallet{wal})
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for goroutine to post signed transaction")
	}
}

// A recipient that is neither a classic (r...) nor an X-address (X.../T...) must
// be rejected at signing time rather than producing a transaction.
func TestSignXRPLPaymentRejectsInvalidRecipient(t *testing.T) {
	setup := setupSignTest(t)
	setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)

	proxyMux, _ := startMockResultServer(t)
	proc := signutils.NewProcessor(setup.testNode, setup.wStorage, proxyMux)
	instr := setup.buildXRPLPaymentTo(t, "zNotAValidXRPAddress",
		[]walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, nil)

	_, _, err := proc.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "address")
}

// rippled rejects a payment to the zero account (temDST_NEEDED), so it must not be signed.
func TestSignXRPLPaymentRejectsZeroAccountRecipient(t *testing.T) {
	setup := setupSignTest(t)
	setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)

	proxyMux, _ := startMockResultServer(t)
	proc := signutils.NewProcessor(setup.testNode, setup.wStorage, proxyMux)
	instr := setup.buildXRPLPaymentTo(t, "rrrrrrrrrrrrrrrrrrrrrhoLvTp",
		[]walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, nil)

	_, _, err := proc.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "destination is the zero account")
}

// Multi-Key Multisig Signing
func TestSignXRPLMultiKeyMultisig(t *testing.T) {
	setup := setupSignTest(t)
	wal1 := setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)
	wal2 := setup.createWallet(t, 2, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)

	proxyMux, responses := startMockResultServer(t)
	proc := signutils.NewProcessor(setup.testNode, setup.wStorage, proxyMux)
	pairs := []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}, {TeeId: setup.teeID, KeyId: 2}}
	instr := setup.buildXRPLPayment(t, pairs, nil, 0, nil)

	_, _, err := proc.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.NoError(t, err)

	select {
	case resp := <-responses:
		require.Equal(t, 2, xrplSignersCountFromResponse(t, resp))
		var txs types.XRPSignResponse
		require.NoError(t, json.Unmarshal(resp.Result.Data, &txs))
		requireValidXRPLSignatures(t, txs)
		requireXRPLSignedByWallets(t, txs, []*wallets.Wallet{wal1, wal2})
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for goroutine to post signed transaction")
	}
}

// Cosigner Validation and Threshold Enforcement
func TestSignXRPLCosignerValidationThreshold(t *testing.T) {
	setup := setupSignTest(t)

	cos1Priv, _ := crypto.GenerateKey()
	cos2Priv, _ := crypto.GenerateKey()
	cos3Priv, _ := crypto.GenerateKey()
	wal := setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{crypto.PubkeyToAddress(cos1Priv.PublicKey), crypto.PubkeyToAddress(cos2Priv.PublicKey), crypto.PubkeyToAddress(cos3Priv.PublicKey)}, 2)

	// Instruction with only 1 cosigner -> should fail
	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, wal.Cosigners[:1], 1, nil)
	_, _, err := setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "the number of provided cosigners does not match the number of saved cosigners")

	// Instruction with 3 cosigners, but threshold is 1 -> should fail
	instr = setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, wal.Cosigners, 1, nil)
	_, _, err = setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "the threshold of provided cosigners does not match the threshold of saved cosigners")

	// Instruction with 3 cosigners and threshold 2 -> should pass
	proxyMux, responses := startMockResultServer(t)
	proc := signutils.NewProcessor(setup.testNode, setup.wStorage, proxyMux)
	instrOK := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, wal.Cosigners, 2, nil)
	_, _, err = proc.SignXRPLPayment(context.Background(), types.Threshold, instrOK, nil, nil, nil)
	require.NoError(t, err)

	select {
	case resp := <-responses:
		require.GreaterOrEqual(t, xrplSignersCountFromResponse(t, resp), 1)
		var txs types.XRPSignResponse
		require.NoError(t, json.Unmarshal(resp.Result.Data, &txs))
		requireValidXRPLSignatures(t, txs)
		requireXRPLSignedByWallets(t, txs, []*wallets.Wallet{wal})
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for goroutine to post signed transaction")
	}
}

// Invalid Payment Instruction Parsing
func TestSignXRPLInvalidInstructionParsing(t *testing.T) {
	setup := setupSignTest(t)

	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, nil)
	instr.OriginalMessage = []byte{0x01, 0x02}

	_, _, err := setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
	require.ErrorIs(t, err, abicoder.ErrTruncated)
}

// Invalid Key Type Rejection and Invalid Signing Algorithm Rejection
func TestSignXRPLInvalidKeyTypeAlgoRejection(t *testing.T) {
	setup := setupSignTest(t)

	// EVM type with XRP algo -> should fail on key type
	setup.createWallet(t, 1, wallets.EVMType, wallets.XRPSignAlgo, []common.Address{}, 0)
	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, nil)
	_, _, err := setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "key type")

	// XRP type with EVM algo -> should fail on signing algo
	setup = setupSignTest(t)
	setup.createWallet(t, 2, wallets.XRPType, wallets.EVMSignAlgo, []common.Address{}, 0)
	instr2 := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 2}}, nil, 0, nil)
	_, _, err = setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr2, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "algorithm")
}

// Wallet Not Found Error
func TestSignXRPLWalletNotFound(t *testing.T) {
	setup := setupSignTest(t)

	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 999}}, nil, 0, nil)
	_, _, err := setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
	require.Equal(t, walletstorage.ErrWalletNonExistent, err)
}

// TEE ID Mismatch Handling
func TestSignXRPLTeeIDMismatchNoKeysForSigning(t *testing.T) {
	setup := setupSignTest(t)

	setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)
	otherTEE := common.HexToAddress("0x1234567890123456789012345678901234567890")
	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: otherTEE, KeyId: 1}}, nil, 0, nil)

	_, _, err := setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no keys for signing")
}

// Invalid XRP Payment Parameters (hits xrpl.CheckNativePayment error)
func TestSignXRPLInvalidXRPParameters(t *testing.T) {
	setup := setupSignTest(t)
	setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)

	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, nil)

	instr.OriginalMessage = testutils.BuildMockPaymentOriginalMessage(
		t, setup.walletID, setup.teeID, 1, 0, 10, []byte{0x27, 0x10, 0x00, 0x00},
		"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
	)
	_, _, err := setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "non positive integer for Amount")

	instr.OriginalMessage = testutils.BuildMockPaymentOriginalMessage(
		t, setup.walletID, setup.teeID, 1, 0, 0, []byte{0x27, 0x10, 0x00, 0x00},
		"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
	)
	_, _, err = setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "zero Fee set")
}

// TestSignXRPLMultiEntryScheduleWithDelay verifies that a fee schedule with
// multiple entries causes the goroutine to post an intermediate result followed
// by a final result after the scheduled delay.
func TestSignXRPLMultiEntryScheduleWithDelay(t *testing.T) {
	setup := setupSignTest(t)
	wal := setup.createWallet(t, 1, wallets.XRPType, wallets.XRPSignAlgo, []common.Address{}, 0)

	proxyMux, responses := startMockResultServer(t)
	proc := signutils.NewProcessor(setup.testNode, setup.wStorage, proxyMux)

	// Two-entry fee schedule:
	//   Entry 0: 50% of MaxFee (5000 BIPS = 0x1388), 0s delay  → posted immediately
	//   Entry 1: 100% of MaxFee (10000 BIPS = 0x2710), 1s delay → posted after 1s
	feeSchedule := []byte{0x13, 0x88, 0x00, 0x00, 0x27, 0x10, 0x00, 0x01}

	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, feeSchedule)

	start := time.Now()
	result, status, err := proc.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, status)
	require.Equal(t, []byte{}, result)

	// First response: intermediate (status=3), arrives immediately (0s delay on entry 0).
	var firstResp *types.ActionResponse
	select {
	case firstResp = <-responses:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for first (intermediate) response")
	}
	require.Equal(t, uint8(3), firstResp.Result.Status)
	var firstTxs types.XRPSignResponse
	require.NoError(t, json.Unmarshal(firstResp.Result.Data, &firstTxs))
	require.Len(t, firstTxs, 1, "first response must contain exactly 1 transaction")
	requireValidXRPLSignatures(t, firstTxs)
	requireXRPLSignedByWallets(t, firstTxs, []*wallets.Wallet{wal})

	// Second response: final (status=1), arrives after the 1s delay on entry 1.
	var secondResp *types.ActionResponse
	select {
	case secondResp = <-responses:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for second (final) response")
	}
	require.GreaterOrEqual(t, time.Since(start), time.Second, "second response must not arrive before the 1s delay")
	require.Equal(t, uint8(1), secondResp.Result.Status)
	var secondTxs types.XRPSignResponse
	require.NoError(t, json.Unmarshal(secondResp.Result.Data, &secondTxs))
	require.Len(t, secondTxs, 2, "second response must contain 2 transactions (cumulative)")
	requireValidXRPLSignatures(t, secondTxs)
	requireXRPLSignedByWallets(t, secondTxs, []*wallets.Wallet{wal})
}

// Invalid Private Key Conversion (hits crypto.ToECDSA error)
func TestSignXRPLInvalidPrivateKey(t *testing.T) {
	setup := setupSignTest(t)

	wal := &wallets.Wallet{
		WalletID:           setup.walletID,
		KeyID:              1,
		PrivateKey:         []byte{0x01, 0x02, 0x03}, // Invalid private key (too short)
		KeyType:            wallets.XRPType,
		SigningAlgo:        wallets.XRPSignAlgo,
		Restored:           false,
		AdminPublicKeys:    []*ecdsa.PublicKey{},
		AdminsThreshold:    0,
		Cosigners:          []common.Address{},
		CosignersThreshold: 0,
		SettingsVersion:    common.Hash{},
		Settings:           []byte{},
		Status:             &wallets.WalletStatus{Nonce: 0, StatusCode: 0},
	}

	err := setup.wStorage.Store(wal)
	require.NoError(t, err)

	instr := setup.buildXRPLPayment(t, []walletpayments.TeeIdKeyIdPair{{TeeId: setup.teeID, KeyId: 1}}, nil, 0, nil)

	_, _, err = setup.processor.SignXRPLPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.Error(t, err)
}

// buildBTCPayment returns a 2-of-3 proposal instruction for the wallet with the
// given cosigner data.
func (s *signTestSetup) buildBTCPayment(t *testing.T, wal *wallets.Wallet, cosigners []common.Address, cosignersThreshold uint64) *instruction.DataFixed {
	t.Helper()

	// The wallet's key and two others. A wallet whose key type names no coin
	// gets its testBTC key, so only the stored key type is wrong.
	keyType := wal.KeyType
	if !slices.Contains(wallets.BTCKeyTypes, keyType) {
		keyType = wallets.TestBTCType
	}
	signers := make([][]byte, 3)
	for i := range signers {
		key := &wallets.Wallet{SigningAlgo: wallets.BTCSignAlgo, KeyType: keyType, PrivateKey: wal.PrivateKey}
		if i > 0 {
			seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
			require.NoError(t, err)
			key.PrivateKey = seed
		}
		pub, err := key.PubKey()
		require.NoError(t, err)
		signers[i] = pub
	}

	prevTxid := chainhash.Hash{0x77}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prevTxid, 0), nil, nil))
	tx.AddTxOut(wire.NewTxOut(10_000, []byte{0x00, 0x14, 0x01}))
	tx.AddTxOut(wire.NewTxOut(batch.FeeBumpValue(batch.MinDustRelayFeeSatPerKvB), batch.P2AScript()))
	tx.AddTxOut(wire.NewTxOut(0, batch.NonceScript(0)))
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	proposer, err := crypto.GenerateKey()
	require.NoError(t, err)
	env := csp.Envelope{
		EligibleGeneration: 1, PaymentCount: 1,
		BlockReference: csp.BlockReference{BlockHash: [32]byte{0xfe}, Height: 1, MedianTimePast: 1_750_000_000, RateSatPerKvB: 1_000},
		RawUnsignedTx:  buf.Bytes(),
		Inputs:         []csp.Input{{ValueSat: 20_000, Chain: 0, Index: 0}},
		PublicKeys:     signers,
		Threshold:      2,
	}
	raw, err := env.Encode()
	require.NoError(t, err)
	chainID, err := s.testNode.ChainID()
	require.NoError(t, err)
	h, err := env.SignHash(chainID)
	require.NoError(t, err)
	sig, err := crypto.Sign(accounts.TextHash(h[:]), proposer)
	require.NoError(t, err)
	pkg := append(raw, sig...)

	commitment, err := env.ChainCommitmentHash()
	require.NoError(t, err)
	original, err := csp.Instruction{
		TeeIdKeyIdPairs:     []walletpayments.TeeIdKeyIdPair{{TeeId: s.teeID, KeyId: wal.KeyID}},
		WalletId:            s.walletID,
		SourceId:            utils.ToHash("testBTC"),
		AccountHash:         testutils.BTCAccountHash(t, utils.ToHash("testBTC"), signers, 2),
		SequencePosition:    1,
		PackageHash:         crypto.Keccak256Hash(pkg),
		ChainCommitmentHash: commitment,
		Proposer:            crypto.PubkeyToAddress(proposer.PublicKey),
	}.Encode()
	require.NoError(t, err)

	return &instruction.DataFixed{
		OPType:                 op.BTC.Hash(),
		OPCommand:              op.Pay.Hash(),
		OriginalMessage:        original,
		AdditionalFixedMessage: pkg,
		Cosigners:              cosigners,
		CosignersThreshold:     cosignersThreshold,
	}
}

func TestSignBTCCosignerValidationThreshold(t *testing.T) {
	setup := setupSignTest(t)

	cos1Priv, _ := crypto.GenerateKey()
	cos2Priv, _ := crypto.GenerateKey()
	cos3Priv, _ := crypto.GenerateKey()
	wal := setup.createWallet(t, 1, wallets.TestBTCType, wallets.BTCSignAlgo, []common.Address{crypto.PubkeyToAddress(cos1Priv.PublicKey), crypto.PubkeyToAddress(cos2Priv.PublicKey), crypto.PubkeyToAddress(cos3Priv.PublicKey)}, 2)

	// Instruction with only 1 cosigner -> should fail
	instr := setup.buildBTCPayment(t, wal, wal.Cosigners[:1], 1)
	_, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "the number of provided cosigners does not match the number of saved cosigners")

	// Instruction with no cosigners -> should fail
	instr = setup.buildBTCPayment(t, wal, nil, 0)
	_, _, err = setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "the number of provided cosigners does not match the number of saved cosigners")

	// Instruction with 3 cosigners, but threshold is 1 -> should fail
	instr = setup.buildBTCPayment(t, wal, wal.Cosigners, 1)
	_, _, err = setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "the threshold of provided cosigners does not match the threshold of saved cosigners")

	// Instruction with 3 cosigners and threshold 2 -> should pass
	instr = setup.buildBTCPayment(t, wal, wal.Cosigners, 2)
	data, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.NoError(t, err)
	var resp types.BTCSignResponse
	require.NoError(t, json.Unmarshal(data, &resp))
	require.Len(t, resp.Signatures, 1)

	env, _, err := csp.SplitPackage(instr.AdditionalFixedMessage)
	require.NoError(t, err)
	require.Equal(t, common.Hash(env.TxID()), resp.TxID)
}

func TestSignBTCSignsUnderEitherBitcoinKeyType(t *testing.T) {
	for _, kt := range wallets.BTCKeyTypes {
		setup := setupSignTest(t)
		wal := setup.createWallet(t, 1, kt, wallets.BTCSignAlgo, []common.Address{}, 0)
		data, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, setup.buildBTCPayment(t, wal, nil, 0), nil, nil, nil)
		require.NoError(t, err)
		var resp types.BTCSignResponse
		require.NoError(t, json.Unmarshal(data, &resp))
		require.Len(t, resp.Signatures, 1)
	}
}

// A key of the other Bitcoin key type is refused when it is loaded: the
// proposal's coin allows only one of them.
func TestSignBTCRefusesTheOtherCoinsKeyType(t *testing.T) {
	for _, c := range []struct{ stored, proposal common.Hash }{
		{wallets.BTCType, wallets.TestBTCType},
		{wallets.TestBTCType, wallets.BTCType},
	} {
		setup := setupSignTest(t)
		wal := setup.createWallet(t, 1, c.stored, wallets.BTCSignAlgo, []common.Address{}, 0)
		// The same seed, published under the proposal's coin.
		other := *wal
		other.KeyType = c.proposal
		instr := setup.buildBTCPayment(t, &other, nil, 0)
		_, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
		require.ErrorContains(t, err, "key type does not allow the action", "stored %s, proposal %s", c.stored, c.proposal)
	}
}

func TestSignBTCInvalidKeyTypeRejection(t *testing.T) {
	setup := setupSignTest(t)

	// XRP type with BTC algo -> should fail on key type
	wal := setup.createWallet(t, 1, wallets.XRPType, wallets.BTCSignAlgo, []common.Address{}, 0)
	instr := setup.buildBTCPayment(t, wal, nil, 0)
	_, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "key type")
}

func TestSignBTCInvalidSigningAlgoRejection(t *testing.T) {
	setup := setupSignTest(t)

	// BTC type with XRP algo -> should fail on signing algo
	btcWal := setup.createWallet(t, 1, wallets.BTCType, wallets.BTCSignAlgo, []common.Address{}, 0)
	setup.createWallet(t, 2, wallets.BTCType, wallets.XRPSignAlgo, []common.Address{}, 0)
	pointed := *btcWal
	pointed.KeyID = 2
	instr := setup.buildBTCPayment(t, &pointed, nil, 0)
	_, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "algorithm")
}

// At End the proposal is checked but not signed.
func TestSignBTCEndChecksButDoesNotSign(t *testing.T) {
	setup := setupSignTest(t)
	wal := setup.createWallet(t, 1, wallets.BTCType, wallets.BTCSignAlgo, []common.Address{}, 0)

	instr := setup.buildBTCPayment(t, wal, nil, 0)
	data, _, err := setup.processor.SignBTCPayment(context.Background(), types.End, instr, nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, data)

	instr.AdditionalFixedMessage = bytes.Clone(instr.AdditionalFixedMessage)
	instr.AdditionalFixedMessage[len(instr.AdditionalFixedMessage)-1] ^= 0x01
	_, _, err = setup.processor.SignBTCPayment(context.Background(), types.End, instr, nil, nil, nil)
	require.ErrorContains(t, err, "does not match the finalized package hash")

	// Signing set without this machine's key -> should fail
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	outsider := &wallets.Wallet{KeyID: wal.KeyID, KeyType: wal.KeyType, SigningAlgo: wallets.BTCSignAlgo, PrivateKey: seed}
	instr = setup.buildBTCPayment(t, outsider, nil, 0)
	_, _, err = setup.processor.SignBTCPayment(context.Background(), types.End, instr, nil, nil, nil)
	require.ErrorContains(t, err, "is not among the envelope's 3 signing keys")
}
