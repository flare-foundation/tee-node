package wallets_test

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
	"github.com/flare-foundation/fcc-node/pkg/btcenvelope"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	"github.com/flare-foundation/fcc-node/pkg/wallets"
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

// fleet builds n bitcoin wallets, as n independent machines generate them, and
// returns them with the keys they published.
func fleet(t *testing.T, n int) ([]*wallets.Wallet, [][]byte) {
	t.Helper()
	ws := make([]*wallets.Wallet, n)
	keys := make([][]byte, n)
	for i := range ws {
		ws[i] = btcWallet(t)
		keys[i] = publishedKeyOf(t, ws[i])
	}
	return ws, keys
}

// witnessScriptFor derives the k-of-n script of one address the way the
// verifier and the proposer do: publicly, from the published keys alone.
func witnessScriptFor(t *testing.T, xpubs [][]byte, threshold uint32, source common.Hash, account uint32, chain uint8, index uint32) []byte {
	t.Helper()
	acct, err := address.DeriveAccountXpubs(coinXpubsFor(t, xpubs, source), account, &chaincfg.MainNetParams)
	require.NoError(t, err)
	_, script, _, err := address.Derive(acct, int(threshold), address.Chain(chain), index, &chaincfg.MainNetParams)
	require.NoError(t, err)
	return script
}

// coinXpubsFor takes each published key one public step down, to the coin type
// the source selects.
func coinXpubsFor(t *testing.T, keys [][]byte, source common.Hash) []string {
	t.Helper()
	coin, err := wallets.BTCCoinType(source)
	require.NoError(t, err)

	out := make([]string, len(keys))
	for i, b := range keys {
		c, err := parsed(t, b).Derive(coin)
		require.NoError(t, err)
		out[i] = c.String()
	}
	return out
}

// spec is what one test proposal varies.
type spec struct {
	signers   [][]byte
	threshold uint32
	source    common.Hash
	account   uint32
	chain     uint8
	index     uint32
}

func twoOfThree(signers [][]byte) spec {
	return spec{signers: signers, threshold: 2, source: wallets.BTCTestSourceID}
}

// proposal builds a transaction spending one input at the address the spec
// names, plus its envelope, the package the machine is handed, and the
// instruction that decided on it.
func proposal(t *testing.T, s spec) (btcenvelope.Envelope, []byte, csp.Instruction, []byte) {
	t.Helper()
	witnessScript := witnessScriptFor(t, s.signers, s.threshold, s.source, s.account, s.chain, s.index)

	prevTxid := chainhash.Hash{0x77}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prevTxid, 0), nil, nil))
	tx.AddTxOut(wire.NewTxOut(inputValue-10_000, []byte{0x00, 0x14, 0x01}))

	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	env := btcenvelope.Envelope{
		ProposerAddress: proposerAddress(),
		Version:         1, WalletID: [32]byte{0x01}, SourceID: s.source,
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

// instructionFor is the chain's record of a decided package.
func instructionFor(env btcenvelope.Envelope, pkg []byte) csp.Instruction {
	return csp.Instruction{
		WalletID: env.WalletID, SourceID: env.SourceID, AccountIndex: env.AccountIndex,
		SequencePosition: env.SequencePosition, Attempt: env.Attempt,
		AnchorIndex: env.AnchorIndex, Nonce: env.Nonce,
		PackageHash: crypto.Keccak256Hash(pkg),
	}
}

// proposerKey signs the packages these tests store; fixed so the address it
// recovers to is stable, which is what the envelope has to name.
var proposerKey, _ = crypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe512961708279e94e4c1a0f4f0f8f8f")

func proposerAddress() common.Address {
	return crypto.PubkeyToAddress(proposerKey.PublicKey)
}

// packOf builds what the DAL stores and the machine binds: envelope ‖ proposer
// signature over the envelope's hash.
func packOf(t *testing.T, e btcenvelope.Envelope) []byte {
	t.Helper()
	raw, err := e.Encode()
	require.NoError(t, err)
	h, err := e.Hash(testChainID)
	require.NoError(t, err)
	sig, err := crypto.Sign(accounts.TextHash(h[:]), proposerKey)
	require.NoError(t, err)
	return append(raw, sig...)
}

// requireTwoMachinesSatisfyTheScript has every machine sign independently,
// assembles a witness from two of the signatures, and runs it through
// Bitcoin's own script engine.
func requireTwoMachinesSatisfyTheScript(t *testing.T, ws []*wallets.Wallet, env btcenvelope.Envelope, pkg []byte, instr csp.Instruction, witnessScript []byte) {
	t.Helper()
	// CHECKMULTISIG requires signatures in the same relative order as the
	// pubkeys in the script, and BIP-67 sorted those by serialized pubkey — an
	// order unrelated to machine identity. Assemble by script position.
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

// The property that matters: k independent machines sign, the facilitator
// assembles, and Bitcoin's own script engine accepts the result.
func TestTwoOfThreeWitnessVerifiesUnderTheScriptEngine(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, pkg, instr, witnessScript := proposal(t, twoOfThree(xpubs))
	requireTwoMachinesSatisfyTheScript(t, ws, env, pkg, instr, witnessScript)
}

// The published keys are not bound to a network: the source picks the coin
// type, so the same keys give each network its own addresses, and both are
// spendable.
func TestTheSourceSelectsTheCoinType(t *testing.T) {
	ws, xpubs := fleet(t, 3)

	test := twoOfThree(xpubs)
	main := twoOfThree(xpubs)
	main.source = wallets.BTCSourceID

	envT, pkgT, instrT, scriptT := proposal(t, test)
	envM, pkgM, instrM, scriptM := proposal(t, main)
	require.NotEqual(t, scriptT, scriptM, "two networks share an address")

	requireTwoMachinesSatisfyTheScript(t, ws, envT, pkgT, instrT, scriptT)
	requireTwoMachinesSatisfyTheScript(t, ws, envM, pkgM, instrM, scriptM)
}

// checkAndSign signs a batch as the processor does at Threshold: checked
// first, then signed.
func checkAndSign(w *wallets.Wallet, instr csp.Instruction, pkg []byte) ([]wallets.BTCInputSignature, error) {
	b, err := w.CheckBTCBatch(instr, pkg, testChainID)
	if err != nil {
		return nil, err
	}
	return w.SignBTCBatch(context.Background(), b)
}

// Substituting the envelope must be refused before any key is touched.
func TestSignRefusesAnUnboundEnvelope(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, instr, _ := proposal(t, twoOfThree(xpubs))

	tampered := env
	tampered.RawUnsignedTx = append(append([]byte{}, env.RawUnsignedTx...), 0x00)
	_, err := ws[0].CheckBTCBatch(instr, packOf(t, tampered), testChainID)
	assert.ErrorContains(t, err, "does not match the finalized package hash")
}

// A machine signs only for a signing set it belongs to.
func TestSignRefusesWhenThisMachineIsNotASigner(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	_, outsider := fleet(t, 1)

	// The set replaces machine 0 with an outsider.
	signers := append([][]byte{outsider[0]}, xpubs[1:]...)
	_, pkg, instr, _ := proposal(t, twoOfThree(signers))

	_, err := ws[0].CheckBTCBatch(instr, pkg, testChainID)
	assert.ErrorContains(t, err, "not among the envelope's signing keys")

	_, err = checkAndSign(ws[1], instr, pkg)
	assert.NoError(t, err, "machine 1 is in the set and must sign")
}

// Every key in the set must be one a machine publishes. A key at another level
// would derive a script no input pays.
func TestSignRefusesAKeyNotPublishedAtThePurposeLevel(t *testing.T) {
	ws, xpubs := fleet(t, 3)

	deeper, err := parsed(t, xpubs[2]).Derive(1)
	require.NoError(t, err)

	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.ParentXpubs = [][]byte{xpubs[0], xpubs[1], serialized(t, deeper)}
	pkg := packOf(t, env)

	_, err = ws[0].CheckBTCBatch(instructionFor(env, pkg), pkg, testChainID)
	assert.ErrorContains(t, err, "is not published at m/87'")
}

// Every key in the set must hold a compressed public key. A serialized private
// key has the same length but marks its key with 0x00, and is refused.
func TestSignRefusesAKeyThatIsNotAPublicKey(t *testing.T) {
	ws, xpubs := fleet(t, 3)

	notPublic := bytes.Clone(xpubs[2])
	notPublic[45] = 0x00

	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.ParentXpubs = [][]byte{xpubs[0], xpubs[1], notPublic}
	pkg := packOf(t, env)

	_, err := ws[0].CheckBTCBatch(instructionFor(env, pkg), pkg, testChainID)
	assert.ErrorContains(t, err, "does not hold a public key")
}

// A bound envelope for a source that is not Bitcoin has no coin type to derive
// at, and must be refused.
func TestSignRefusesANonBitcoinSource(t *testing.T) {
	ws, xpubs := fleet(t, 3)

	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.SourceID = utils.ToHash("XRP")
	pkg := packOf(t, env)

	_, err := ws[0].CheckBTCBatch(instructionFor(env, pkg), pkg, testChainID)
	assert.ErrorContains(t, err, "is not a bitcoin source")
}

// The envelope's coordinates and the transaction's outpoints must describe the
// same inputs, or the value being signed over belongs to a different input.
func TestSignRefusesWhenOutpointsDisagree(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))

	mismatched := env
	mismatched.Inputs = []csp.Input{{
		Txid: [32]byte{0x99}, Vout: 0, ValueSat: uint64(inputValue), Chain: 0, Index: 0,
	}}
	mismatchedPkg := packOf(t, mismatched)

	// Bound to its own instruction, so only the outpoint disagreement remains.
	_, err := ws[0].CheckBTCBatch(instructionFor(mismatched, mismatchedPkg), mismatchedPkg, testChainID)
	assert.ErrorContains(t, err, "describes a different outpoint")
}

// Different addresses use different keys, so the same fleet signing at other
// coordinates must produce different signatures.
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

// One published key serves every account, because the account level is a
// NON-HARDENED child. So a proposal naming a different account must still be
// signable, and must produce a different witness script — a machine that
// ignored the account coordinate would sign for the wrong address.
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

// An escrow input is spent through its HTLC's timeout branch, whose quorum is
// the wallet's own k-of-n. The machine must rebuild that script from the
// signing set, and sign for it with the key the script contains.
func TestSignAnEscrowInputCommitsToTheHTLC(t *testing.T) {
	ws, xpubs := fleet(t, 3)

	custodian, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x42}, 32))
	escrow := csp.Escrow{
		PreimageHash:    sha256.Sum256([]byte("preimage")),
		CustodianPubKey: custodian.PubKey().SerializeCompressed(),
		Timeout:         1_800_000_000,
		Chain:           0,
		Index:           5,
	}

	// Input 0 is the anchor, which can never be an escrow output.
	anchor, escrowOut := chainhash.Hash{0x77}, chainhash.Hash{0x88}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&anchor, 0), nil, nil))
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&escrowOut, 1), nil, nil))
	tx.AddTxOut(wire.NewTxOut(2*inputValue-10_000, []byte{0x00, 0x14, 0x01}))
	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	env := btcenvelope.Envelope{
		ProposerAddress: proposerAddress(),
		Version:         1, WalletID: [32]byte{0x01}, SourceID: wallets.BTCTestSourceID,
		EligibleGeneration: 1, PaymentCount: 1,
		RawUnsignedTx: buf.Bytes(),
		Inputs: []csp.Input{
			{Txid: anchor, Vout: 0, ValueSat: uint64(inputValue), Chain: 0, Index: 0},
			{Txid: escrowOut, Vout: 1, ValueSat: uint64(inputValue), Chain: escrow.Chain, Index: escrow.Index, IsEscrow: true},
		},
		Escrow:      escrow,
		ParentXpubs: xpubs,
		Threshold:   2,
	}
	pkg := packOf(t, env)

	htlcScript, _, err := htlc.ForWallet(coinXpubsFor(t, xpubs, env.SourceID), env.AccountIndex, 2, htlc.Terms{
		PreimageHash:    escrow.PreimageHash,
		CustodianPubKey: escrow.CustodianPubKey,
		Timeout:         int64(escrow.Timeout),
		Chain:           address.Chain(escrow.Chain),
		Index:           escrow.Index,
	}, &chaincfg.MainNetParams)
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

// contribution is one machine's signature together with the script position
// its pubkey occupies.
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

// cancelledAfter reports cancellation once it has been asked n times, so a
// batch that checked only before it started would never see it.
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

// A batch is checked for cancellation input by input: once the instruction's
// time is up, the work stops part way through rather than running on.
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

	b, err := ws[0].CheckBTCBatch(instr, pkg, testChainID)
	require.NoError(t, err)
	sigs, err := ws[0].SignBTCBatch(context.Background(), b)
	require.NoError(t, err)
	require.Len(t, sigs, 3)

	_, err = ws[0].SignBTCBatch(&cancelledAfter{Context: context.Background(), n: 1}, b)
	require.ErrorIs(t, err, context.Canceled)
}

// An address index in the hardened range cannot be derived from the published
// keys, so a batch naming one is refused up front rather than part way through.
func TestSignRefusesAHardenedAddressIndex(t *testing.T) {
	ws, xpubs := fleet(t, 3)
	env, _, _, _ := proposal(t, twoOfThree(xpubs))
	env.Inputs[0].Index = 1 << 31
	pkg := packOf(t, env)

	_, err := ws[0].CheckBTCBatch(instructionFor(env, pkg), pkg, testChainID)
	assert.ErrorContains(t, err, "is in the hardened range")
}
