package signutils_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
	"github.com/stretchr/testify/require"

	"github.com/flare-foundation/fcc-node/internal/processors/instructions/signutils"
	"github.com/flare-foundation/fcc-node/pkg/btcenvelope"
	"github.com/flare-foundation/fcc-node/pkg/types"
	wallets "github.com/flare-foundation/fcc-node/pkg/wallets"
)

// buildBTCPayment returns a settled 2-of-3 batch spending one input of the
// stored wallet, with the given cosigner data on the instruction.
func (s *signXRPLTestSetup) buildBTCPayment(t *testing.T, wal *wallets.Wallet, cosigners []common.Address, cosignersThreshold uint64) *instruction.DataFixed {
	t.Helper()

	signers := make([][]byte, 3)
	for i := range signers {
		key := wal
		if i > 0 {
			seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
			require.NoError(t, err)
			key = &wallets.Wallet{SigningAlgo: wallets.BTCSignAlgo, PrivateKey: seed}
		}
		pub, err := key.PubKey()
		require.NoError(t, err)
		signers[i] = pub
	}

	prevTxid := chainhash.Hash{0x77}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prevTxid, 0), nil, nil))
	tx.AddTxOut(wire.NewTxOut(10_000, []byte{0x00, 0x14, 0x01}))
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	proposer, err := crypto.GenerateKey()
	require.NoError(t, err)
	env := btcenvelope.Envelope{
		Version: 1, WalletID: s.walletID, SourceID: wallets.BTCSourceID, EligibleGeneration: 1, PaymentCount: 1,
		RawUnsignedTx:   buf.Bytes(),
		Inputs:          []csp.Input{{Txid: prevTxid, Vout: 0, ValueSat: 20_000, Chain: 0, Index: 0}},
		ProposerAddress: crypto.PubkeyToAddress(proposer.PublicKey),
		ParentXpubs:     signers,
		Threshold:       2,
	}
	raw, err := env.Encode()
	require.NoError(t, err)
	chainID, err := s.testNode.ChainID()
	require.NoError(t, err)
	h, err := env.Hash(chainID)
	require.NoError(t, err)
	sig, err := crypto.Sign(accounts.TextHash(h[:]), proposer)
	require.NoError(t, err)
	pkg := append(raw, sig...)

	original, err := csp.EncodeInstruction(csp.Instruction{
		TeeIDKeyIDPairs: []csp.TeeIDKeyIDPair{{TeeID: s.teeID, KeyID: wal.KeyID}},
		WalletID:        s.walletID,
		SourceID:        env.SourceID,
		PackageHash:     crypto.Keccak256Hash(pkg),
	})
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

// A bitcoin batch is held to the wallet's cosigners exactly as an XRP payment
// is: an instruction naming fewer of them, none at all, or another threshold
// is refused before any key is used.
func TestSignBTCCosignerValidationThreshold(t *testing.T) {
	setup := setupSignXRPLTest(t)

	cos1Priv, _ := crypto.GenerateKey()
	cos2Priv, _ := crypto.GenerateKey()
	cos3Priv, _ := crypto.GenerateKey()
	wal := setup.createWallet(t, 1, wallets.BTCType, wallets.BTCSignAlgo, []common.Address{crypto.PubkeyToAddress(cos1Priv.PublicKey), crypto.PubkeyToAddress(cos2Priv.PublicKey), crypto.PubkeyToAddress(cos3Priv.PublicKey)}, 2)

	// Instruction with only 1 cosigner -> should fail
	instr := setup.buildBTCPayment(t, wal, wal.Cosigners[:1], 1)
	_, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "the number of provided cosigners does not match the number of saved cosigners")

	// Instruction naming no cosigners at all -> should fail, or the data
	// providers alone could authorize a spend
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
	var resp signutils.BTCSignResponse
	require.NoError(t, json.Unmarshal(data, &resp))
	require.Len(t, resp.Signatures, 1)
}

func TestSignBTCInvalidKeyTypeRejection(t *testing.T) {
	setup := setupSignXRPLTest(t)

	// XRP type with BTC algo -> should fail on key type
	wal := setup.createWallet(t, 1, wallets.XRPType, wallets.BTCSignAlgo, []common.Address{}, 0)
	instr := setup.buildBTCPayment(t, wal, nil, 0)
	_, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "key type")
}

func TestSignBTCInvalidSigningAlgoRejection(t *testing.T) {
	setup := setupSignXRPLTest(t)

	// BTC type with XRP algo -> should fail on signing algo. The batch is built
	// for a real bitcoin key, then pointed at the mislabelled one.
	btcWal := setup.createWallet(t, 1, wallets.BTCType, wallets.BTCSignAlgo, []common.Address{}, 0)
	setup.createWallet(t, 2, wallets.BTCType, wallets.XRPSignAlgo, []common.Address{}, 0)
	pointed := *btcWal
	pointed.KeyID = 2
	instr := setup.buildBTCPayment(t, &pointed, nil, 0)
	_, _, err := setup.processor.SignBTCPayment(context.Background(), types.Threshold, instr, nil, nil, nil)
	require.ErrorContains(t, err, "algorithm")
}

// End reports whether the Threshold step went through, so it checks the batch
// as signing would but signs nothing: the answer is empty, and a package the
// chain did not finalize, or a set this machine is not in, is still refused.
func TestSignBTCEndChecksButDoesNotSign(t *testing.T) {
	setup := setupSignXRPLTest(t)
	wal := setup.createWallet(t, 1, wallets.BTCType, wallets.BTCSignAlgo, []common.Address{}, 0)

	instr := setup.buildBTCPayment(t, wal, nil, 0)
	data, _, err := setup.processor.SignBTCPayment(context.Background(), types.End, instr, nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, data)

	instr.AdditionalFixedMessage = bytes.Clone(instr.AdditionalFixedMessage)
	instr.AdditionalFixedMessage[len(instr.AdditionalFixedMessage)-1] ^= 0x01
	_, _, err = setup.processor.SignBTCPayment(context.Background(), types.End, instr, nil, nil, nil)
	require.ErrorContains(t, err, "does not match the finalized package hash")

	// A batch built for another machine's key, pointed at this one.
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	outsider := &wallets.Wallet{KeyID: wal.KeyID, SigningAlgo: wallets.BTCSignAlgo, PrivateKey: seed}
	instr = setup.buildBTCPayment(t, outsider, nil, 0)
	_, _, err = setup.processor.SignBTCPayment(context.Background(), types.End, instr, nil, nil, nil)
	require.ErrorContains(t, err, "not among the envelope's signing keys")
}
