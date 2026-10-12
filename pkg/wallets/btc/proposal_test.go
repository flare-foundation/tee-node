package btc_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	"github.com/flare-foundation/fcc-node/pkg/wallets/btc"
	"github.com/flare-foundation/go-flare-common/pkg/btc/address"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/btc/htlc"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testChainID = uint64(31337)
	inputValue  = int64(500_000_000)
)

// fleet returns n testBTC machines and their published keys in raw form.
func fleet(t *testing.T, n int) ([]machine, [][]byte) {
	t.Helper()
	return fleetOn(t, n, &chaincfg.TestNet3Params)
}

func fleetOn(t *testing.T, n int, params *chaincfg.Params) ([]machine, [][]byte) {
	t.Helper()
	ws := make([]machine, n)
	keys := make([][]byte, n)
	for i := range ws {
		ws[i] = newMachine(t, params)
		keys[i] = rawKeyOf(t, ws[i])
	}
	return ws, keys
}

// rawKeyOf returns the machine's published key in its raw 78-byte form.
func rawKeyOf(t *testing.T, w machine) []byte {
	t.Helper()
	raw, err := csp.DecodeXpub(string(publishedKeyOf(t, w)))
	require.NoError(t, err)
	return raw
}

// keyParamsOf returns the chain parameters of a set of envelope keys.
func keyParamsOf(t *testing.T, keys [][]byte) *chaincfg.Params {
	t.Helper()
	env := csp.Envelope{ParentXpubs: keys}
	params, err := env.KeyParams()
	require.NoError(t, err)
	return params
}

// witnessScriptFor derives an address's witness script from the published keys.
func witnessScriptFor(t *testing.T, xpubs [][]byte, threshold uint32, account uint32, chain uint8, index uint32) []byte {
	t.Helper()
	params := keyParamsOf(t, xpubs)
	env := csp.Envelope{ParentXpubs: xpubs}
	acct, err := address.DeriveAccountXpubs(env.XpubStrings(), account, params)
	require.NoError(t, err)
	_, script, _, err := address.Derive(acct, int(threshold), address.Chain(chain), index, params)
	require.NoError(t, err)
	return script
}

// spec describes a test proposal.
type spec struct {
	signers   [][]byte
	threshold uint32
	account   uint32
	chain     uint8
	index     uint32
}

func twoOfThree(signers [][]byte) spec {
	return spec{signers: signers, threshold: 2}
}

// testBTCSource is the source ID of test network proposals.
var testBTCSource = utils.ToHash("testBTC")

// proposal returns a one-input proposal for spec: its envelope, package,
// instruction and witness script.
func proposal(t *testing.T, s spec) (csp.Envelope, []byte, csp.Instruction, []byte) {
	t.Helper()
	witnessScript := witnessScriptFor(t, s.signers, s.threshold, s.account, s.chain, s.index)

	prevTxid := chainhash.Hash{0x77}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prevTxid, 0), nil, nil))
	tx.AddTxOut(wire.NewTxOut(inputValue-10_000, []byte{0x00, 0x14, 0x01}))

	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	env := csp.Envelope{
		ProposerAddress: proposerAddress(),
		Version:         csp.EnvelopeVersion, WalletID: [32]byte{0x01}, SourceID: testBTCSource,
		AccountIndex: s.account, SequencePosition: 0, EligibleGeneration: 1,
		InstructionType: 0, PaymentCount: 1, AnchorIndex: 0, Nonce: 0, Attempt: 0,
		RawUnsignedTx: buf.Bytes(),
		Inputs: []csp.Input{
			{Txid: prevTxid, Vout: 0, ValueSat: uint64(inputValue), Chain: s.chain, Index: s.index},
		},
		ParentXpubs: s.signers,
		Threshold:   s.threshold,
	}
	pkg := packOf(t, env)
	return env, pkg, instructionFor(env, pkg), witnessScript
}

// instructionFor returns the finalized instruction for a package.
func instructionFor(env csp.Envelope, pkg []byte) csp.Instruction {
	return csp.Instruction{
		WalletID: env.WalletID, SourceID: env.SourceID, AccountIndex: env.AccountIndex,
		SequencePosition: env.SequencePosition, Attempt: env.Attempt,
		PackageHash: crypto.Keccak256Hash(pkg),
	}
}

// proposerKey signs the test packages.
var proposerKey, _ = crypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe512961708279e94e4c1a0f4f0f8f8f")

func proposerAddress() common.Address {
	return crypto.PubkeyToAddress(proposerKey.PublicKey)
}

// packOf returns the envelope followed by the proposer's signature.
func packOf(t *testing.T, e csp.Envelope) []byte {
	t.Helper()
	raw, err := e.Encode()
	require.NoError(t, err)
	h, err := e.Hash(testChainID)
	require.NoError(t, err)
	sig, err := crypto.Sign(accounts.TextHash(h[:]), proposerKey)
	require.NoError(t, err)
	return append(raw, sig...)
}

// tamperedPackage returns a signed package whose envelope bytes were edited
// after encoding, so it holds an envelope Encode would refuse.
func tamperedPackage(t *testing.T, env csp.Envelope, edit func(encoded []byte)) ([]byte, csp.Instruction) {
	t.Helper()
	raw, err := env.Encode()
	require.NoError(t, err)
	edit(raw)
	pkg := append(raw, make([]byte, csp.ProposerSigLen)...)
	return pkg, instructionFor(env, pkg)
}

// keyAt returns the offset of a raw key in an encoded envelope.
func keyAt(t *testing.T, encoded, key []byte) int {
	t.Helper()
	at := bytes.Index(encoded, key)
	require.GreaterOrEqual(t, at, 0, "the key is not in the encoding")
	return at
}

// requireTwoMachinesSatisfyTheScript signs with every machine, assembles a
// witness from two signatures and runs it through the script engine.
func requireTwoMachinesSatisfyTheScript(t *testing.T, ws []machine, env csp.Envelope, pkg []byte, instr csp.Instruction, witnessScript []byte) {
	t.Helper()
	// CHECKMULTISIG needs signatures in script key order.
	pubOrder := pubkeyOrder(t, witnessScript)
	contributions := make([]contribution, 0, len(ws))
	for i, w := range ws {
		sigs, err := checkAndSign(op.Pay, w, instr, pkg)
		require.NoError(t, err, "machine %d", i)
		require.Len(t, sigs, 1)
		pos, ok := pubOrder[string(sigs[0].PubKey)]
		require.True(t, ok, "machine %d signed with a key that is not in the script", i)
		contributions = append(contributions, contribution{pos: pos, sig: sigs[0].Signature})
	}
	sortByPos(contributions)

	witness := wire.TxWitness{nil} // CHECKMULTISIG's off-by-one dummy
	for _, c := range contributions[:2] {
		witness = append(witness, append(append([]byte{}, c.sig...), byte(txscript.SigHashAll)))
	}
	witness = append(witness, witnessScript)

	tx := decodeTx(t, env.RawUnsignedTx)
	tx.TxIn[0].Witness = witness

	pkScript := p2wsh(t, witnessScript)
	prevouts := txscript.NewCannedPrevOutputFetcher(pkScript, inputValue)
	vm, err := txscript.NewEngine(pkScript, tx, 0,
		txscript.StandardVerifyFlags, nil, txscript.NewTxSigHashes(tx, prevouts), inputValue, prevouts)
	require.NoError(t, err)
	require.NoError(t, vm.Execute(), "the assembled 2-of-3 witness did not verify")
}

func TestTwoOfThreeWitnessVerifiesUnderTheScriptEngine(t *testing.T) {
	for _, params := range networks {
		ws, xpubs := fleetOn(t, 3, params)
		env, pkg, instr, witnessScript := proposal(t, twoOfThree(xpubs))
		requireTwoMachinesSatisfyTheScript(t, ws, env, pkg, instr, witnessScript)
	}
}

// A set under another coin than the key's is refused, even if it holds this
// seed's key for that coin.
func TestSignRefusesKeysUnderAnotherCoin(t *testing.T) {
	ws, _ := fleetOn(t, 3, &chaincfg.MainNetParams)
	mainnetKeys := make([][]byte, len(ws))
	for i, w := range ws {
		mainnetKeys[i] = rawKeyOf(t, w)
	}
	_, pkg, instr, _ := proposal(t, twoOfThree(mainnetKeys))

	_, err := checkAndSign(op.Pay, onNetwork(ws[0], &chaincfg.TestNet3Params), instr, pkg)
	assert.ErrorContains(t, err, "the proposal's keys are under coin 0', but this key is under coin 1'")

	_, err = checkAndSign(op.Pay, ws[0], instr, pkg)
	assert.NoError(t, err, "the mainnet machine must sign its own coin's set")
}

// checkAndSign parses, checks and signs a proposal, as the processor does at
// Threshold.
func checkAndSign(command op.Command, w machine, instr csp.Instruction, pkg []byte) ([]btc.InputSignature, error) {
	p, err := btc.ParseProposal(command, instr, pkg, testChainID)
	if err != nil {
		return nil, err
	}
	if err := btc.CheckProposal(w.seed, w.params, p); err != nil {
		return nil, err
	}
	return btc.SignProposal(context.Background(), w.seed, p)
}

func TestSignRefusesAnUnboundEnvelope(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, instr, _ := proposal(t, twoOfThree(xpubs))

	tampered := env
	tampered.RawUnsignedTx = append(append([]byte{}, env.RawUnsignedTx...), 0x00)
	_, err := btc.ParseProposal(op.Pay, instr, packOf(t, tampered), testChainID)
	assert.ErrorContains(t, err, "does not match the finalized package hash")
}

func TestSignRefusesWhenThisMachineIsNotASigner(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	_, outsider := fleet(t, 1)

	signers := append([][]byte{outsider[0]}, xpubs[1:]...)
	_, pkg, instr, _ := proposal(t, twoOfThree(signers))

	p, err := btc.ParseProposal(op.Pay, instr, pkg, testChainID)
	require.NoError(t, err)
	err = btc.CheckProposal(ws[0].seed, ws[0].params, p)
	assert.ErrorContains(t, err, "key is not among the envelope's 3 signing keys")

	_, err = checkAndSign(op.Pay, ws[1], instr, pkg)
	assert.NoError(t, err, "machine 1 is in the set and must sign")
}

// A version-1 envelope has no signing set and is refused.
func TestSignRefusesAVersionOneEnvelope(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	pkg, instr := tamperedPackage(t, env, func(b []byte) {
		// Word 0 is the tuple offset; word 1 is the version.
		require.Equal(t, byte(csp.EnvelopeVersion), b[63])
		b[63] = 1
	})
	_, err := btc.ParseProposal(op.Pay, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "envelope version 1, want 2")
}

func TestSignRefusesAKeyNotAtTheWalletLevel(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	pkg, instr := tamperedPackage(t, env, func(b []byte) {
		b[keyAt(t, b, xpubs[2])+4] = 3 // depth
	})
	_, err := btc.ParseProposal(op.Pay, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "at depth 3, want 2")
}

// A serialized private key has the right length but is refused.
func TestSignRefusesAKeyThatIsNotAPublicKey(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	pkg, instr := tamperedPackage(t, env, func(b []byte) {
		b[keyAt(t, b, xpubs[2])+45] = 0x00
	})
	_, err := btc.ParseProposal(op.Pay, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "does not carry a compressed public key")
}

// A signer repeated under another chain code, or as its negation, is refused.
func TestSignRefusesASignerRepeatedUpToSign(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	for name, repeat := range map[string]func([]byte){
		"other chain code": func(k []byte) { k[13] ^= 0xff },
		"negation":         func(k []byte) { k[45] ^= 0x01 },
	} {
		pkg, instr := tamperedPackage(t, env, func(b []byte) {
			at := keyAt(t, b, xpubs[2])
			copy(b[at:at+csp.XpubLen], xpubs[0])
			repeat(b[at : at+csp.XpubLen])
		})
		_, err := btc.ParseProposal(op.Pay, instr, pkg, testChainID)
		assert.ErrorContains(t, err, "repeats an earlier signer", name)
	}
}

func TestSignRefusesKeysThatDisagreeOnTheCoin(t *testing.T) {
	_, xpubs := fleet(t, 3)
	_, mainnet := fleetOn(t, 1, &chaincfg.MainNetParams)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	pkg, instr := tamperedPackage(t, env, func(b []byte) {
		at := keyAt(t, b, xpubs[2])
		copy(b[at:at+csp.XpubLen], mainnet[0])
	})
	_, err := btc.ParseProposal(op.Pay, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "the keys disagree on the coin")
}

func TestSignRefusesWhenOutpointsDisagree(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	mismatched := env
	mismatched.Inputs = []csp.Input{{
		Txid: [32]byte{0x99}, Vout: 0, ValueSat: uint64(inputValue), Chain: 0, Index: 0,
	}}
	mismatchedPkg := packOf(t, mismatched)

	_, err := btc.ParseProposal(op.Pay, instructionFor(mismatched, mismatchedPkg), mismatchedPkg, testChainID)
	assert.ErrorContains(t, err, "describes a different outpoint")
}

func TestSignUsesThePerInputKey(t *testing.T) {
	ws, xpubs := fleet(t, 3)

	_, pkgA, instrA, _ := proposal(t, twoOfThree(xpubs))
	sigA, err := checkAndSign(op.Pay, ws[0], instrA, pkgA)
	require.NoError(t, err)

	other := twoOfThree(xpubs)
	other.chain, other.index = 1, 4
	_, pkgB, instrB, _ := proposal(t, other)
	sigB, err := checkAndSign(op.Pay, ws[0], instrB, pkgB)
	require.NoError(t, err)

	assert.NotEqual(t, sigA[0].PubKey, sigB[0].PubKey,
		"the same key was used for two different derivation paths")
}

func TestASecondAccountDerivesItsOwnScript(t *testing.T) {
	ws, xpubs := fleet(t, 3)

	_, _, _, scriptAcct0 := proposal(t, twoOfThree(xpubs))
	acct1 := twoOfThree(xpubs)
	acct1.account = 1
	envA1, pkgA1, instrA1, scriptAcct1 := proposal(t, acct1)

	require.NotEqual(t, scriptAcct0, scriptAcct1,
		"two accounts under one published key must not share a witness script")
	requireTwoMachinesSatisfyTheScript(t, ws, envA1, pkgA1, instrA1, scriptAcct1)
}

// Instruction kinds, numbered as ICspInstructions.InstructionKind.
const (
	kindPayment uint8 = iota
	kindConsolidation
	kindEscrowCreate
	kindEscrowReclaim
)

// testEscrow returns escrow terms whose timeout-branch keys are at 0/5.
func testEscrow() csp.Escrow {
	custodian, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x42}, 32))
	return csp.Escrow{
		PreimageHash:    sha256.Sum256([]byte("preimage")),
		CustodianPubKey: custodian.PubKey().SerializeCompressed(),
		Timeout:         1_800_000_000,
		Chain:           0,
		Index:           5,
	}
}

// htlcScriptOf rebuilds the envelope's escrow script.
func htlcScriptOf(t *testing.T, env csp.Envelope) []byte {
	t.Helper()
	script, _, err := htlc.ForWallet(env.XpubStrings(), env.AccountIndex, int(env.Threshold), htlc.Terms{
		PreimageHash:    env.Escrow.PreimageHash,
		CustodianPubKey: env.Escrow.CustodianPubKey,
		Timeout:         int64(env.Escrow.Timeout),
		Chain:           address.Chain(env.Escrow.Chain),
		Index:           env.Escrow.Index,
	}, keyParamsOf(t, env.ParentXpubs))
	require.NoError(t, err)
	return script
}

// escrowCreateProposal returns an escrow create that pays into its escrow n
// times.
func escrowCreateProposal(t *testing.T, xpubs [][]byte, n int) csp.Envelope {
	t.Helper()
	env := csp.Envelope{
		ProposerAddress: proposerAddress(),
		Version:         csp.EnvelopeVersion, WalletID: [32]byte{0x01}, SourceID: testBTCSource,
		EligibleGeneration: 1, InstructionType: kindEscrowCreate,
		Escrow:      testEscrow(),
		ParentXpubs: xpubs,
		Threshold:   2,
	}

	prev := chainhash.Hash{0x77}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prev, 0), nil, nil))
	escrowOut := p2wsh(t, htlcScriptOf(t, env))
	for range n {
		tx.AddTxOut(wire.NewTxOut(100_000, escrowOut))
	}
	tx.AddTxOut(wire.NewTxOut(inputValue-200_000, []byte{0x00, 0x14, 0x01}))
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	env.RawUnsignedTx = buf.Bytes()
	env.Inputs = []csp.Input{{Txid: prev, Vout: 0, ValueSat: uint64(inputValue)}}
	return env
}

// escrowProposal returns an escrow reclaim whose second input is the escrow,
// with that input's key at the given coordinates.
func escrowProposal(t *testing.T, xpubs [][]byte, inputChain uint8, inputIndex uint32) csp.Envelope {
	t.Helper()
	// Input 0 is the anchor and cannot be an escrow.
	anchor, escrowOut := chainhash.Hash{0x77}, chainhash.Hash{0x88}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&anchor, 0), nil, nil))
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&escrowOut, 1), nil, nil))
	tx.AddTxOut(wire.NewTxOut(2*inputValue-10_000, []byte{0x00, 0x14, 0x01}))
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	return csp.Envelope{
		ProposerAddress: proposerAddress(),
		Version:         csp.EnvelopeVersion, WalletID: [32]byte{0x01}, SourceID: testBTCSource,
		EligibleGeneration: 1, InstructionType: kindEscrowReclaim,
		RawUnsignedTx: buf.Bytes(),
		Inputs: []csp.Input{
			{Txid: anchor, Vout: 0, ValueSat: uint64(inputValue), Chain: 0, Index: 0},
			{Txid: escrowOut, Vout: 1, ValueSat: uint64(inputValue), Chain: inputChain, Index: inputIndex, IsEscrow: true},
		},
		Escrow:      testEscrow(),
		ParentXpubs: xpubs,
		Threshold:   2,
	}
}

// An escrow input is signed against the HTLC script.
func TestSignAnEscrowInputCommitsToTheHTLC(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env := escrowProposal(t, xpubs, 0, 5)
	pkg := packOf(t, env)
	inScript := pubkeyOrder(t, htlcScriptOf(t, env))

	for i, w := range ws {
		sigs, err := checkAndSign(op.EscrowReclaim, w, instructionFor(env, pkg), pkg)
		require.NoError(t, err, "machine %d", i)
		require.Len(t, sigs, 2)
		_, ok := inScript[string(sigs[1].PubKey)]
		assert.True(t, ok, "machine %d signed the escrow input with a key its HTLC does not contain", i)
	}
}

// An escrow input whose key is not one of its HTLC's timeout-branch keys is
// refused.
func TestSignRefusesAnEscrowInputOutsideItsHTLC(t *testing.T) {
	_, xpubs := fleet(t, 3)
	for _, c := range []struct {
		chain uint8
		index uint32
	}{{0, 6}, {1, 5}} {
		env := escrowProposal(t, xpubs, c.chain, c.index)
		pkg := packOf(t, env)
		_, err := btc.ParseProposal(op.EscrowReclaim, instructionFor(env, pkg), pkg, testChainID)
		assert.ErrorContains(t, err, "but the escrow's keys are at 0/5", "input key at %d/%d", c.chain, c.index)
	}
}

// parse binds a modified envelope and parses it under the command.
func parse(t *testing.T, command op.Command, env csp.Envelope) error {
	t.Helper()
	pkg := packOf(t, env)
	_, err := btc.ParseProposal(command, instructionFor(env, pkg), pkg, testChainID)
	return err
}

// A command accepts only proposals of the kind dispatched under it.
func TestParseRefusesAProposalOfAnotherKind(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	for _, command := range []op.Command{op.Consolidate, op.EscrowCreate, op.EscrowReclaim} {
		assert.ErrorContains(t, parse(t, command, env), "but the envelope is kind 0", "%s", command)
	}
	assert.ErrorContains(t, parse(t, op.Prove, env), "is not a bitcoin proposal command")

	env.InstructionType = kindConsolidation
	assert.NoError(t, parse(t, op.Consolidate, env))
	assert.ErrorContains(t, parse(t, op.Pay, env), "but the envelope is kind 1")
}

// A payment's first attempt is dispatched under Pay and its later ones under
// Reissue.
func TestParseMatchesPayAndReissueToTheAttempt(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	assert.NoError(t, parse(t, op.Pay, env))
	assert.ErrorContains(t, parse(t, op.Reissue, env), "does not dispatch attempt 0")

	env.Attempt = 1
	assert.NoError(t, parse(t, op.Reissue, env))
	assert.ErrorContains(t, parse(t, op.Pay, env), "does not dispatch attempt 1")
}

func TestParseRefusesAPaymentWithAnEscrow(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.Escrow = testEscrow()
	assert.ErrorContains(t, parse(t, op.Pay, env), "a payment or consolidation carries an escrow")

	reclaim := escrowProposal(t, xpubs, 0, 5)
	reclaim.InstructionType = kindPayment
	assert.ErrorContains(t, parse(t, op.Pay, reclaim), "a payment or consolidation carries an escrow")
}

func TestParseRefusesAReclaimWithoutAnEscrowInput(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env := escrowProposal(t, xpubs, 0, 5)
	env.Inputs[1].IsEscrow = false
	assert.ErrorContains(t, parse(t, op.EscrowReclaim, env), "an escrow reclaim spends no escrow")
}

// An escrow create pays into its escrow exactly once and spends no escrow.
func TestParseChecksTheEscrowCreateOutput(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env := escrowCreateProposal(t, xpubs, 1)
	pkg := packOf(t, env)
	sigs, err := checkAndSign(op.EscrowCreate, ws[0], instructionFor(env, pkg), pkg)
	require.NoError(t, err)
	require.Len(t, sigs, 1)

	for _, n := range []int{0, 2} {
		assert.ErrorContains(t, parse(t, op.EscrowCreate, escrowCreateProposal(t, xpubs, n)),
			"pays into the escrow", "%d escrow outputs", n)
	}

	reclaim := escrowProposal(t, xpubs, 0, 5)
	reclaim.InstructionType = kindEscrowCreate
	assert.ErrorContains(t, parse(t, op.EscrowCreate, reclaim), "input 1: an escrow create spends an escrow")

	env.Escrow = csp.Escrow{}
	assert.ErrorContains(t, parse(t, op.EscrowCreate, env), "an escrow create carries no escrow terms")
}

func decodeTx(t *testing.T, raw []byte) *wire.MsgTx {
	t.Helper()
	var tx wire.MsgTx
	require.NoError(t, tx.DeserializeNoWitness(bytes.NewReader(raw)))
	return &tx
}

func p2wsh(t *testing.T, witnessScript []byte) []byte {
	t.Helper()
	h := sha256.Sum256(witnessScript)
	s, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).AddData(h[:]).Script()
	require.NoError(t, err)
	return s
}

// pubkeyOrder maps each pubkey in a CHECKMULTISIG script to its position.
func pubkeyOrder(t *testing.T, script []byte) map[string]int {
	t.Helper()
	out := map[string]int{}
	tokenizer := txscript.MakeScriptTokenizer(0, script)
	pos := 0
	for tokenizer.Next() {
		if d := tokenizer.Data(); len(d) == 33 {
			out[string(d)] = pos
			pos++
		}
	}
	require.NoError(t, tokenizer.Err())
	return out
}

// contribution is a signature and its key's position in the script.
type contribution struct {
	pos int
	sig []byte
}

func sortByPos(c []contribution) {
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j].pos < c[j-1].pos; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
}

// cancelledAfter is a context whose Err reports cancellation after n calls.
type cancelledAfter struct {
	context.Context //nolint:containedctx // a test double that only overrides Err
	n               int
}

func (c *cancelledAfter) Err() error {
	if c.n == 0 {
		return context.Canceled
	}
	c.n--
	return nil
}

func TestSignStopsPartWayThroughWhenCancelled(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	tx := wire.NewMsgTx(3)
	env.Inputs = nil
	for i := range 3 {
		prev := chainhash.Hash{0x77, byte(i)}
		tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prev, 0), nil, nil))
		env.Inputs = append(env.Inputs, csp.Input{Txid: prev, Vout: 0, ValueSat: uint64(inputValue)})
	}
	tx.AddTxOut(wire.NewTxOut(inputValue-10_000, []byte{0x00, 0x14, 0x01}))
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))
	env.RawUnsignedTx = buf.Bytes()
	pkg := packOf(t, env)
	instr := instructionFor(env, pkg)

	p, err := btc.ParseProposal(op.Pay, instr, pkg, testChainID)
	require.NoError(t, err)
	require.NoError(t, btc.CheckProposal(ws[0].seed, ws[0].params, p))
	sigs, err := btc.SignProposal(context.Background(), ws[0].seed, p)
	require.NoError(t, err)
	require.Len(t, sigs, 3)

	_, err = btc.SignProposal(&cancelledAfter{Context: context.Background(), n: 1}, ws[0].seed, p)
	require.ErrorIs(t, err, context.Canceled)
}

func TestSignRefusesAHardenedAddressIndex(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.Inputs[0].Index = 1 << 31
	pkg := packOf(t, env)

	_, err := btc.ParseProposal(op.Pay, instructionFor(env, pkg), pkg, testChainID)
	assert.ErrorContains(t, err, "is in the hardened range")
}
