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
		sigs, err := checkAndSign(w, instr, pkg)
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

	_, err := checkAndSign(onNetwork(ws[0], &chaincfg.TestNet3Params), instr, pkg)
	assert.ErrorContains(t, err, "the proposal's keys are under coin 0', but this key is under coin 1'")

	_, err = checkAndSign(ws[0], instr, pkg)
	assert.NoError(t, err, "the mainnet machine must sign its own coin's set")
}

// checkAndSign checks and signs a batch, as the processor does at Threshold.
func checkAndSign(w machine, instr csp.Instruction, pkg []byte) ([]btc.InputSignature, error) {
	b, err := btc.CheckBatch(w.seed, w.params, instr, pkg, testChainID)
	if err != nil {
		return nil, err
	}
	return btc.SignBatch(context.Background(), w.seed, b)
}

func TestSignRefusesAnUnboundEnvelope(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, instr, _ := proposal(t, twoOfThree(xpubs))

	tampered := env
	tampered.RawUnsignedTx = append(append([]byte{}, env.RawUnsignedTx...), 0x00)
	_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instr, packOf(t, tampered), testChainID)
	assert.ErrorContains(t, err, "does not match the finalized package hash")
}

func TestSignRefusesWhenThisMachineIsNotASigner(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	_, outsider := fleet(t, 1)

	signers := append([][]byte{outsider[0]}, xpubs[1:]...)
	_, pkg, instr, _ := proposal(t, twoOfThree(signers))

	_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "key is not among the envelope's 3 signing keys")

	_, err = checkAndSign(ws[1], instr, pkg)
	assert.NoError(t, err, "machine 1 is in the set and must sign")
}

// A version-1 envelope has no signing set and is refused.
func TestSignRefusesAVersionOneEnvelope(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	pkg, instr := tamperedPackage(t, env, func(b []byte) {
		// Word 0 is the tuple offset; word 1 is the version.
		require.Equal(t, byte(csp.EnvelopeVersion), b[63])
		b[63] = 1
	})
	_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "envelope version 1, want 2")
}

func TestSignRefusesAKeyNotAtTheWalletLevel(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	pkg, instr := tamperedPackage(t, env, func(b []byte) {
		b[keyAt(t, b, xpubs[2])+4] = 3 // depth
	})
	_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "at depth 3, want 2")
}

// A serialized private key has the right length but is refused.
func TestSignRefusesAKeyThatIsNotAPublicKey(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	pkg, instr := tamperedPackage(t, env, func(b []byte) {
		b[keyAt(t, b, xpubs[2])+45] = 0x00
	})
	_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "does not carry a compressed public key")
}

// A signer repeated under another chain code, or as its negation, is refused.
func TestSignRefusesASignerRepeatedUpToSign(t *testing.T) {
	ws, xpubs := fleet(t, 3)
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
		_, err := btc.CheckBatch(ws[1].seed, ws[1].params, instr, pkg, testChainID)
		assert.ErrorContains(t, err, "repeats an earlier signer", name)
	}
}

func TestSignRefusesKeysThatDisagreeOnTheCoin(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	_, mainnet := fleetOn(t, 1, &chaincfg.MainNetParams)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	pkg, instr := tamperedPackage(t, env, func(b []byte) {
		at := keyAt(t, b, xpubs[2])
		copy(b[at:at+csp.XpubLen], mainnet[0])
	})
	_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "the keys disagree on the coin")
}

func TestSignRefusesWhenOutpointsDisagree(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	mismatched := env
	mismatched.Inputs = []csp.Input{{
		Txid: [32]byte{0x99}, Vout: 0, ValueSat: uint64(inputValue), Chain: 0, Index: 0,
	}}
	mismatchedPkg := packOf(t, mismatched)

	_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instructionFor(mismatched, mismatchedPkg), mismatchedPkg, testChainID)
	assert.ErrorContains(t, err, "describes a different outpoint")
}

func TestSignUsesThePerInputKey(t *testing.T) {
	ws, xpubs := fleet(t, 3)

	_, pkgA, instrA, _ := proposal(t, twoOfThree(xpubs))
	sigA, err := checkAndSign(ws[0], instrA, pkgA)
	require.NoError(t, err)

	other := twoOfThree(xpubs)
	other.chain, other.index = 1, 4
	_, pkgB, instrB, _ := proposal(t, other)
	sigB, err := checkAndSign(ws[0], instrB, pkgB)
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

// escrowProposal returns a two-input proposal whose second input is an escrow
// output, with that input's key at the given coordinates, and its escrow terms.
func escrowProposal(t *testing.T, xpubs [][]byte, inputChain uint8, inputIndex uint32) (csp.Envelope, csp.Escrow) {
	t.Helper()
	custodian, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x42}, 32))
	escrow := csp.Escrow{
		PreimageHash:    sha256.Sum256([]byte("preimage")),
		CustodianPubKey: custodian.PubKey().SerializeCompressed(),
		Timeout:         1_800_000_000,
		Chain:           0,
		Index:           5,
	}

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
		EligibleGeneration: 1, PaymentCount: 1,
		RawUnsignedTx: buf.Bytes(),
		Inputs: []csp.Input{
			{Txid: anchor, Vout: 0, ValueSat: uint64(inputValue), Chain: 0, Index: 0},
			{Txid: escrowOut, Vout: 1, ValueSat: uint64(inputValue), Chain: inputChain, Index: inputIndex, IsEscrow: true},
		},
		Escrow:      escrow,
		ParentXpubs: xpubs,
		Threshold:   2,
	}, escrow
}

// An escrow input is signed against the HTLC script.
func TestSignAnEscrowInputCommitsToTheHTLC(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, escrow := escrowProposal(t, xpubs, 0, 5)
	pkg := packOf(t, env)

	htlcScript, _, err := htlc.ForWallet(env.XpubStrings(), env.AccountIndex, 2, htlc.Terms{
		PreimageHash:    escrow.PreimageHash,
		CustodianPubKey: escrow.CustodianPubKey,
		Timeout:         int64(escrow.Timeout),
		Chain:           address.Chain(escrow.Chain),
		Index:           escrow.Index,
	}, keyParamsOf(t, xpubs))
	require.NoError(t, err)
	inScript := pubkeyOrder(t, htlcScript)

	for i, w := range ws {
		sigs, err := checkAndSign(w, instructionFor(env, pkg), pkg)
		require.NoError(t, err, "machine %d", i)
		require.Len(t, sigs, 2)
		_, ok := inScript[string(sigs[1].PubKey)]
		assert.True(t, ok, "machine %d signed the escrow input with a key its HTLC does not contain", i)
	}
}

// An escrow input whose key is not one of its HTLC's timeout-branch keys is
// refused.
func TestSignRefusesAnEscrowInputOutsideItsHTLC(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	for _, c := range []struct {
		chain uint8
		index uint32
	}{{0, 6}, {1, 5}} {
		env, _ := escrowProposal(t, xpubs, c.chain, c.index)
		pkg := packOf(t, env)
		_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instructionFor(env, pkg), pkg, testChainID)
		assert.ErrorContains(t, err, "but the escrow's keys are at 0/5", "input key at %d/%d", c.chain, c.index)
	}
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

	b, err := btc.CheckBatch(ws[0].seed, ws[0].params, instr, pkg, testChainID)
	require.NoError(t, err)
	sigs, err := btc.SignBatch(context.Background(), ws[0].seed, b)
	require.NoError(t, err)
	require.Len(t, sigs, 3)

	_, err = btc.SignBatch(&cancelledAfter{Context: context.Background(), n: 1}, ws[0].seed, b)
	require.ErrorIs(t, err, context.Canceled)
}

func TestSignRefusesAHardenedAddressIndex(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.Inputs[0].Index = 1 << 31
	pkg := packOf(t, env)

	_, err := btc.CheckBatch(ws[0].seed, ws[0].params, instructionFor(env, pkg), pkg, testChainID)
	assert.ErrorContains(t, err, "is in the hardened range")
}
