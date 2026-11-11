package btc_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	"github.com/flare-foundation/fcc-node/pkg/wallets/btc"
	"github.com/flare-foundation/go-flare-common/pkg/btc/account"
	"github.com/flare-foundation/go-flare-common/pkg/btc/batch"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/btc/escrow"
	"github.com/flare-foundation/go-flare-common/pkg/btc/multisig"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testChainID = uint64(31337)
	inputValue  = int64(500_000_000)
)

// fleet returns n testBTC machines and their published keys, the form an
// envelope carries.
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
		keys[i] = publishedKeyOf(t, ws[i])
	}
	return ws, keys
}

// keyParamsOf returns the chain parameters of a set of envelope keys.
func keyParamsOf(t *testing.T, keys [][]byte) *chaincfg.Params {
	t.Helper()
	env := csp.Envelope{PublicKeys: keys}
	params, err := env.KeyParams()
	require.NoError(t, err)
	return params
}

// witnessScriptFor derives an address's witness script from the published keys.
func witnessScriptFor(t *testing.T, xpubs [][]byte, threshold uint64, accountIndex uint32, chain uint8, index uint32) []byte {
	t.Helper()
	params := keyParamsOf(t, xpubs)
	env := csp.Envelope{PublicKeys: xpubs}
	acct, err := account.DeriveAccountXpubs(env.PublicKeys, accountIndex, params)
	require.NoError(t, err)
	script, _, err := account.DeriveScript(acct, int(threshold), account.Chain(chain), index, params)
	require.NoError(t, err)
	return script
}

// spec describes a test proposal.
type spec struct {
	signers   [][]byte
	threshold uint64
	account   uint32
	chain     uint8
	index     uint32
}

func twoOfThree(signers [][]byte) spec {
	return spec{signers: signers, threshold: 2}
}

// testBTCSource is the source ID of test network proposals.
var testBTCSource = utils.ToHash("testBTC")

// accountAddressOn returns the account's registered address, its anchor 0,
// encoded for net.
func accountAddressOn(t *testing.T, xpubs [][]byte, threshold uint64, account uint32, net *chaincfg.Params) string {
	t.Helper()
	h := sha256.Sum256(witnessScriptFor(t, xpubs, threshold, account, 0, 0))
	a, err := btcutil.NewAddressWitnessScriptHash(h[:], net)
	require.NoError(t, err)
	return a.EncodeAddress()
}

// accountHashFor names the account of a signing set as the chain does,
// keccak256(abi.encode(sourceId, accountAddress)).
func accountHashFor(t *testing.T, xpubs [][]byte, threshold uint64, account uint32) [32]byte {
	t.Helper()
	return csp.AccountHashOf(testBTCSource, accountAddressOn(t, xpubs, threshold, account, keyParamsOf(t, xpubs)))
}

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
		WalletId:        [32]byte{0x01}, SourceId: testBTCSource,
		AccountIndex: s.account, SequencePosition: 1, EligibleGeneration: 1,
		InstructionKind: csp.KindPayment, PaymentCount: 1, AnchorIndex: 0, Nonce: 0, Attempt: 0,
		AccountHash:   accountHashFor(t, s.signers, s.threshold, s.account),
		FeeReference:  csp.FeeReference{BlockHash: [32]byte{0xfe}, Height: 1, RateSatPerKvB: 1_000},
		RawUnsignedTx: buf.Bytes(),
		Inputs: []csp.Input{
			{Txid: prevTxid, Vout: 0, ValueSat: uint64(inputValue), Chain: s.chain, Index: s.index},
		},
		PublicKeys: s.signers,
		Threshold:  s.threshold,
	}
	pkg := packOf(t, env)
	return env, pkg, instructionFor(env, pkg), witnessScript
}

// instructionFor returns the finalized instruction for a package.
func instructionFor(env csp.Envelope, pkg []byte) csp.Instruction {
	return csp.Instruction{
		WalletId: env.WalletId, SourceId: env.SourceId, AccountIndex: env.AccountIndex,
		AccountHash:      env.AccountHash,
		SequencePosition: env.SequencePosition, Attempt: env.Attempt,
		PackageHash:         crypto.Keccak256Hash(pkg),
		ChainCommitmentHash: env.ChainCommitmentHash(),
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

// tamperedRefusal edits an encoded envelope, requires ParseProposal to refuse
// the package holding it, and returns the envelope decoder's own reason, which
// the package's fallback to its unsigned form would otherwise mask.
func tamperedRefusal(t *testing.T, env csp.Envelope, edit func(encoded []byte)) error {
	t.Helper()
	raw, err := env.Encode()
	require.NoError(t, err)
	edit(raw)
	pkg := append(append([]byte{}, raw...), make([]byte, csp.ProposerSigLen)...)
	_, err = btc.ParseProposal(op.Pay, instructionFor(env, pkg), pkg, testChainID)
	require.Error(t, err)
	_, err = csp.Decode(raw)
	return err
}

// replaceKey overwrites key in an encoded envelope with another key of the same
// length.
func replaceKey(t *testing.T, encoded, key, with []byte) {
	t.Helper()
	require.Len(t, with, len(key))
	at := bytes.Index(encoded, key)
	require.GreaterOrEqual(t, at, 0, "the key is not in the encoding")
	copy(encoded[at:], with)
}

// editedKey returns a copy of key, a serialized extended key, with edit
// applied.
func editedKey(key []byte, edit func(serialized []byte)) []byte {
	out := bytes.Clone(key)
	edit(out)
	return out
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
		mainnetKeys[i] = publishedKeyOf(t, w)
	}
	_, pkg, instr, _ := proposal(t, twoOfThree(mainnetKeys))

	_, err := checkAndSign(op.Pay, onNetwork(ws[0], &chaincfg.TestNet3Params), instr, pkg)
	assert.ErrorContains(t, err, "the proposal's keys are under coin 0', but this key is under coin 1'")

	_, err = checkAndSign(op.Pay, ws[0], instr, pkg)
	assert.NoError(t, err, "the mainnet machine must sign its own coin's set")
}

// checkAndSign parses, checks and signs a proposal, as the processor does at
// Threshold.
func checkAndSign(command op.Command, w machine, instr csp.Instruction, pkg []byte) ([]multisig.InputSignature, error) {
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
	tampered.EligibleGeneration++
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

// An envelope that is not its canonical encoding is refused: a word appended
// to it, as a field appended by a later layout would be, is not ignored.
func TestSignRefusesANonCanonicalEnvelope(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	raw, err := env.Encode()
	require.NoError(t, err)
	h, err := env.Hash(testChainID)
	require.NoError(t, err)
	sig, err := crypto.Sign(accounts.TextHash(h[:]), proposerKey)
	require.NoError(t, err)
	pkg := append(append(raw, make([]byte, 32)...), sig...)
	instr := instructionFor(env, pkg)

	_, err = btc.ParseProposal(op.Pay, instr, pkg, testChainID)
	assert.ErrorContains(t, err, "decoding the proposal package")
}

func TestSignRefusesAKeyNotAtTheWalletLevel(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	err := tamperedRefusal(t, env, func(b []byte) {
		replaceKey(t, b, xpubs[2], editedKey(xpubs[2], func(k []byte) { k[4] = 3 })) // depth
	})
	assert.ErrorContains(t, err, "at depth 3, want 2")
}

// A serialized private key has the right length but is refused.
func TestSignRefusesAKeyThatIsNotAPublicKey(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	err := tamperedRefusal(t, env, func(b []byte) {
		replaceKey(t, b, xpubs[2], editedKey(xpubs[2], func(k []byte) { k[45] = 0x00 }))
	})
	assert.ErrorContains(t, err, "key 2: parsing: a private extended key")
}

// A signer repeated under another chain code, or as its negation, is refused.
func TestSignRefusesASignerRepeatedUpToSign(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	for name, repeat := range map[string]func([]byte){
		"other chain code": func(k []byte) { k[13] ^= 0xff },
		"negation":         func(k []byte) { k[45] ^= 0x01 },
	} {
		err := tamperedRefusal(t, env, func(b []byte) {
			replaceKey(t, b, xpubs[2], editedKey(xpubs[0], repeat))
		})
		assert.ErrorContains(t, err, "key 2 duplicates key 0", name)
	}
}

func TestSignRefusesKeysThatDisagreeOnTheCoin(t *testing.T) {
	_, xpubs := fleet(t, 3)
	_, mainnet := fleetOn(t, 1, &chaincfg.MainNetParams)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	err := tamperedRefusal(t, env, func(b []byte) {
		replaceKey(t, b, xpubs[2], mainnet[0])
	})
	assert.ErrorContains(t, err, "the keys disagree on the coin")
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

// testEscrow returns escrow terms.
func testEscrow() escrow.Terms {
	counterparty, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x42}, 32))
	return escrow.Terms{
		PreimageHash:       sha256.Sum256([]byte("preimage")),
		CounterpartyPubKey: counterparty.PubKey().SerializeCompressed(),
		ExpiresAt:          1_800_000_000,
	}
}

// escrowScriptOf builds the script of the escrow with the given terms under the
// envelope's wallet.
func escrowScriptOf(t *testing.T, env csp.Envelope, terms escrow.Terms) []byte {
	t.Helper()
	script, err := escrow.ForWallet(env.PublicKeys, env.AccountIndex, int(env.Threshold), terms,
		keyParamsOf(t, env.PublicKeys))
	require.NoError(t, err)
	return script
}

// escrowCreateProposal returns an escrow create that pays into its escrow n
// times.
func escrowCreateProposal(t *testing.T, xpubs [][]byte, n int) csp.Envelope {
	t.Helper()
	env := csp.Envelope{
		ProposerAddress: proposerAddress(),
		WalletId:        [32]byte{0x01}, SourceId: testBTCSource,
		SequencePosition: 1, EligibleGeneration: 1, InstructionKind: csp.KindEscrowCreate,
		AccountHash:  accountHashFor(t, xpubs, 2, 0),
		FeeReference: csp.FeeReference{BlockHash: [32]byte{0xfe}, Height: 1, RateSatPerKvB: 1_000},
		Escrow:       testEscrow(),
		PublicKeys:   xpubs,
		Threshold:    2,
	}

	prev := chainhash.Hash{0x77}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prev, 0), nil, nil))
	escrowOut := p2wsh(t, escrowScriptOf(t, env, env.Escrow))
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

// spentEscrowCreate is the sequence position of the escrow create whose
// expired escrow withEscrowInput spends.
const spentEscrowCreate = 5

// withEscrowInput returns env with one more input, an expired escrow of the
// account spent through its timeout path, whose terms are testEscrow's.
func withEscrowInput(t *testing.T, env csp.Envelope) csp.Envelope {
	t.Helper()
	escrowOut := chainhash.Hash{0x88}
	env = withTx(t, env, func(tx *wire.MsgTx) {
		tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&escrowOut, 1), nil, nil))
	})
	env.Inputs = append(slices.Clone(env.Inputs), csp.Input{
		Txid: escrowOut, Vout: 1, ValueSat: uint64(inputValue),
		Chain: uint8(escrow.TimeoutChain), Index: escrow.TimeoutIndex, EscrowCreatePosition: spentEscrowCreate,
	})
	env.SpentEscrows = append(slices.Clone(env.SpentEscrows), testEscrow())
	return env
}

// escrowSpendProposal returns a payment whose second input is an expired
// escrow.
func escrowSpendProposal(t *testing.T, xpubs [][]byte) csp.Envelope {
	t.Helper()
	// Input 0 is the anchor and cannot be an escrow.
	anchor := chainhash.Hash{0x77}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&anchor, 0), nil, nil))
	tx.AddTxOut(wire.NewTxOut(2*inputValue-10_000, []byte{0x00, 0x14, 0x01}))
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	return withEscrowInput(t, csp.Envelope{
		ProposerAddress: proposerAddress(),
		WalletId:        [32]byte{0x01}, SourceId: testBTCSource,
		SequencePosition: 1, EligibleGeneration: 1, InstructionKind: csp.KindPayment,
		AccountHash:   accountHashFor(t, xpubs, 2, 0),
		FeeReference:  csp.FeeReference{BlockHash: [32]byte{0xfe}, Height: 1, RateSatPerKvB: 1_000},
		RawUnsignedTx: buf.Bytes(),
		Inputs:        []csp.Input{{Txid: anchor, Vout: 0, ValueSat: uint64(inputValue), Chain: 0, Index: 0}},
		PublicKeys:    xpubs,
		Threshold:     2,
	})
}

// An escrow input is signed against the HTLC script of its spent escrow terms.
func TestSignAnEscrowInputCommitsToTheHTLC(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env := escrowSpendProposal(t, xpubs)
	pkg := packOf(t, env)
	inScript := pubkeyOrder(t, escrowScriptOf(t, env, env.SpentEscrows[0]))

	for i, w := range ws {
		sigs, err := checkAndSign(op.Pay, w, instructionFor(env, pkg), pkg)
		require.NoError(t, err, "machine %d", i)
		require.Len(t, sigs, 2)
		_, ok := inScript[string(sigs[1].PubKey)]
		assert.True(t, ok, "machine %d signed the escrow input with a key its HTLC does not contain", i)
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
	for _, command := range []op.Command{op.Consolidate, op.EscrowCreate} {
		assert.ErrorContains(t, parse(t, command, env), "does not dispatch attempt", "%s", command)
	}
	assert.ErrorContains(t, parse(t, op.Prove, env), "does not dispatch attempt")

	consolidation := voidProposal(t, xpubs, csp.KindConsolidation, wire.NewTxOut(inputValue-20_000, changePkScript(t, xpubs)))
	assert.NoError(t, parse(t, op.Consolidate, consolidation))
	assert.ErrorContains(t, parse(t, op.Pay, consolidation), "does not dispatch attempt")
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

// A payment carries no escrow terms of its own, whether or not it spends an
// expired escrow.
func TestParseRefusesAPaymentWithEscrowTerms(t *testing.T) {
	_, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.Escrow = testEscrow()
	assert.ErrorContains(t, parse(t, op.Pay, env), "a payment or consolidation carries escrow terms")

	spend := escrowSpendProposal(t, xpubs)
	spend.Escrow = testEscrow()
	assert.ErrorContains(t, parse(t, op.Pay, spend), "a payment or consolidation carries escrow terms")
}

// Every kind may spend an expired escrow, and each machine signs it against its
// HTLC.
func TestEveryKindMaySpendAnExpiredEscrow(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	change := changePkScript(t, xpubs)
	for name, c := range map[string]struct {
		command op.Command
		env     csp.Envelope
	}{
		"a payment":          {op.Pay, escrowSpendProposal(t, xpubs)},
		"an escrow create":   {op.EscrowCreate, withEscrowInput(t, escrowCreateProposal(t, xpubs, 1))},
		"a consolidation":    {op.Consolidate, withEscrowInput(t, voidProposal(t, xpubs, csp.KindConsolidation, wire.NewTxOut(inputValue, change)))},
		"a nullified create": {op.Consolidate, withEscrowInput(t, voidProposal(t, xpubs, csp.KindEscrowCreate, wire.NewTxOut(inputValue, change)))},
	} {
		pkg := packOf(t, c.env)
		htlc := pubkeyOrder(t, escrowScriptOf(t, c.env, testEscrow()))
		escrowInput := len(c.env.Inputs) - 1
		sigs, err := checkAndSign(c.command, ws[0], instructionFor(c.env, pkg), pkg)
		require.NoError(t, err, name)
		require.Len(t, sigs, len(c.env.Inputs), name)
		_, ok := htlc[string(sigs[escrowInput].PubKey)]
		assert.True(t, ok, "%s: the escrow input is not signed with a key of its HTLC", name)
	}
}

// An escrow create pays into its escrow exactly once.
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

	env.Escrow = escrow.Terms{}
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
	assert.ErrorContains(t, err, "cannot derive a hardened key from a public key")
}

// The envelope's signing set must derive the account the instruction names,
// whichever encoding of the coin's networks the account was registered under.
func TestParseHoldsTheSigningSetToTheAccount(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	_, outsider := fleet(t, 1)

	// Registered on regtest, which shares the test coin with testnet.
	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.AccountHash = csp.AccountHashOf(testBTCSource,
		accountAddressOn(t, xpubs, 2, 0, &chaincfg.RegressionNetParams))
	pkg := packOf(t, env)
	_, err := checkAndSign(op.Pay, ws[0], instructionFor(env, pkg), pkg)
	require.NoError(t, err)

	// A set holding this machine's key and a key that is not the wallet's,
	// named under the wallet's own account.
	wallet := env.AccountHash
	forged := [][]byte{xpubs[0], xpubs[1], outsider[0]}
	env, _, _, _ = proposal(t, twoOfThree(forged))
	env.AccountHash = wallet
	err = parse(t, op.Pay, env)
	assert.ErrorContains(t, err, "do not derive the account the instruction names")

	// The wallet's keys under another account index.
	env, _, _, _ = proposal(t, twoOfThree(xpubs))
	env.AccountIndex = 1
	env.AccountHash = wallet
	assert.ErrorContains(t, parse(t, op.Pay, env), "do not derive the account the instruction names")

	// The same address under another source.
	env, _, _, _ = proposal(t, twoOfThree(xpubs))
	env.SourceId = utils.ToHash("BTC")
	assert.ErrorContains(t, parse(t, op.Pay, env), "do not derive the account the instruction names")

	// A mainnet address does not name a test account.
	env, _, _, _ = proposal(t, twoOfThree(xpubs))
	env.AccountHash = csp.AccountHashOf(testBTCSource,
		accountAddressOn(t, xpubs, 2, 0, &chaincfg.MainNetParams))
	assert.ErrorContains(t, parse(t, op.Pay, env), "do not derive the account the instruction names")
}

// changePkScript returns the account's change scriptPubKey (1/0).
func changePkScript(t *testing.T, xpubs [][]byte) []byte {
	t.Helper()
	return p2wsh(t, witnessScriptFor(t, xpubs, 2, 0, 1, 0))
}

// voidNonce is the nonce of the transactions voidProposal builds.
const voidNonce = 7

// voidProposal returns a consolidation proposal of the given kind, a nullified
// escrow create for the escrow kind: two of the wallet's coins merged after the
// batch prefix into the given outputs, no escrow and no terms.
func voidProposal(t *testing.T, xpubs [][]byte, kind uint8, outputs ...*wire.TxOut) csp.Envelope {
	t.Helper()
	tx := wire.NewMsgTx(3)
	inputs := make([]csp.Input, 0, 2)
	for i := range 2 {
		prev := chainhash.Hash{0x77, byte(i)}
		tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prev, 0), nil, nil))
		inputs = append(inputs, csp.Input{Txid: prev, Vout: 0, ValueSat: uint64(inputValue), Index: uint32(i)})
	}
	anchor := p2wsh(t, witnessScriptFor(t, xpubs, 2, 0, 0, 0))
	tx.AddTxOut(wire.NewTxOut(10_000, anchor))
	tx.AddTxOut(wire.NewTxOut(batch.P2AValueSat, batch.P2AScript()))
	tx.AddTxOut(wire.NewTxOut(0, batch.NonceScript(voidNonce)))
	for _, o := range outputs {
		tx.AddTxOut(o)
	}
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))
	return csp.Envelope{
		ProposerAddress: proposerAddress(),
		WalletId:        [32]byte{0x01}, SourceId: testBTCSource,
		SequencePosition: 1, EligibleGeneration: 1, InstructionKind: kind, Attempt: 1, Nonce: voidNonce,
		AccountHash:   accountHashFor(t, xpubs, 2, 0),
		FeeReference:  csp.FeeReference{BlockHash: [32]byte{0xfe}, Height: 1, RateSatPerKvB: 1_000},
		RawUnsignedTx: buf.Bytes(),
		Inputs:        inputs,
		PublicKeys:    xpubs,
		Threshold:     2,
	}
}

// A nullified escrow create is dispatched under Consolidate while its envelope
// keeps the escrow's kind; it is signed as the consolidation it is, and only in
// that shape.
func TestParseSignsANullifiedEscrowUnderConsolidate(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	change := changePkScript(t, xpubs)
	elsewhere := []byte{0x00, 0x14, 0x01}
	kind := csp.KindEscrowCreate
	env := voidProposal(t, xpubs, kind, wire.NewTxOut(inputValue-20_000, change))
	pkg := packOf(t, env)
	sigs, err := checkAndSign(op.Consolidate, ws[0], instructionFor(env, pkg), pkg)
	require.NoError(t, err)
	require.Len(t, sigs, 2)

	// Under its own command the void is judged as the escrow it is not.
	assert.Error(t, parse(t, op.EscrowCreate, env))

	for name, c := range map[string]struct {
		env  csp.Envelope
		want string
	}{
		"pays elsewhere": {voidProposal(t, xpubs, kind, wire.NewTxOut(1_000, change), wire.NewTxOut(1_000, elsewhere)), "not this wallet's change address"},
		"pays no change": {voidProposal(t, xpubs, kind), "creates no output for the wallet"},
		"splits a coin":  {voidProposal(t, xpubs, kind, wire.NewTxOut(1_000, change), wire.NewTxOut(1_000, change)), "is not a consolidation"},
	} {
		assert.ErrorContains(t, parse(t, op.Consolidate, c.env), c.want, name)
	}

	withTerms := env
	withTerms.Escrow = testEscrow()
	assert.ErrorContains(t, parse(t, op.Consolidate, withTerms), "carries escrow terms")

	withPayments := env
	withPayments.PaymentCount = 1
	assert.ErrorContains(t, parse(t, op.Consolidate, withPayments), "declares 1 payments")

	// Consolidate does not accept a payment.
	payment, _, _, _ := proposal(t, twoOfThree(xpubs))
	assert.ErrorContains(t, parse(t, op.Consolidate, payment), "does not dispatch attempt")
}

// withTx returns env with its transaction changed by edit.
func withTx(t *testing.T, env csp.Envelope, edit func(*wire.MsgTx)) csp.Envelope {
	t.Helper()
	tx := decodeTx(t, env.RawUnsignedTx)
	edit(tx)
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))
	env.RawUnsignedTx = buf.Bytes()
	return env
}

// A consolidation, and a nullified escrow create signed as one, opens with
// the batch prefix and pays only the account's change address. Its anchor
// output holds exactly account.MinAnchorValueSat and its fee-bump output at
// most batch.P2AValueSat.
func TestParseChecksAConsolidationsOutputs(t *testing.T) {
	_, xpubs := fleet(t, 3)
	change := changePkScript(t, xpubs)
	for _, kind := range []uint8{csp.KindConsolidation, csp.KindEscrowCreate} {
		env := voidProposal(t, xpubs, kind, wire.NewTxOut(inputValue-20_000, change))
		require.NoError(t, parse(t, op.Consolidate, env), "kind %d", kind)
		for _, v := range []int64{0, batch.P2AValueSat - 1} {
			below := withTx(t, env, func(tx *wire.MsgTx) { tx.TxOut[1].Value = v })
			require.NoError(t, parse(t, op.Consolidate, below), "kind %d: fee-bump value %d", kind, v)
		}

		wrongNonce := env
		wrongNonce.Nonce++
		for name, c := range map[string]struct {
			env  csp.Envelope
			want string
		}{
			"pays elsewhere": {voidProposal(t, xpubs, kind, wire.NewTxOut(1_000, []byte{0x00, 0x14, 0x01})), "not this wallet's change address"},
			"no anchor":      {withTx(t, env, func(tx *wire.MsgTx) { tx.TxOut[0].PkScript = change }), "output[0] does not pay the anchor"},
			"anchor value": {withTx(t, env, func(tx *wire.MsgTx) { tx.TxOut[0].Value = account.MinAnchorValueSat + 1 }),
				"the anchor value is"},
			"fee-bump value": {withTx(t, env, func(tx *wire.MsgTx) { tx.TxOut[1].Value = batch.P2AValueSat + 1 }), batch.ErrFeeBumpOutput.Error()},
			"wrong nonce":    {wrongNonce, "carries nonce 7, want 8"},
			"a payment group": {withTx(t, env, func(tx *wire.MsgTx) {
				tx.TxOut = append(tx.TxOut[:3], wire.NewTxOut(0, batch.ReferenceScript([32]byte{0x01})), tx.TxOut[3])
			}), "not this wallet's change address"},
		} {
			assert.ErrorContains(t, parse(t, op.Consolidate, c.env), c.want, "kind %d: %s", kind, name)
		}
	}
}

// An escrow may expire after 2038-01-19, up to nLockTime's ceiling: its
// timeout is pushed as a 5-byte script number from 0x80000000.
func TestSignAnEscrowExpiringAfter2038(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	for _, expiresAt := range []uint64{0x80000000, 0xFFFFFFFF} {
		env := escrowSpendProposal(t, xpubs)
		env.SpentEscrows[0].ExpiresAt = expiresAt
		pkg := packOf(t, env)
		sigs, err := checkAndSign(op.Pay, ws[0], instructionFor(env, pkg), pkg)
		require.NoError(t, err, "expiry %#x", expiresAt)
		require.Len(t, sigs, 2)
		_, ok := pubkeyOrder(t, escrowScriptOf(t, env, env.SpentEscrows[0]))[string(sigs[1].PubKey)]
		assert.True(t, ok)
	}
}
