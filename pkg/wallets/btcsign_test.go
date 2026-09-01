package wallets_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-node/pkg/wallets"
	"github.com/flare-foundation/go-flare-common/pkg/btc/address"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testNet     = "regtest"
	testChainID = uint64(31337)
	inputValue  = int64(500_000_000)
)

// fleet builds n bitcoin wallets sharing one 2-of-3 binding, which is the
// shape a real deployment has: independent machines, one wallet.
func fleet(t *testing.T, n, threshold int) []*wallets.Wallet {
	t.Helper()
	ws := make([]*wallets.Wallet, n)
	xpubs := make([]string, n)
	for i := range ws {
		seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
		require.NoError(t, err)
		ws[i] = &wallets.Wallet{
			SigningAlgo: wallets.BTCSignAlgo,
			KeyType:     wallets.BTCType,
			PrivateKey:  seed,
			Settings:    hexutil.Bytes(testNet),
			Status:      &wallets.WalletStatus{},
		}
		p, err := ws[i].KeyExistenceProof(common0())
		require.NoError(t, err)
		xpubs[i] = string(p.PublicKey)
	}
	binding, err := json.Marshal(wallets.BTCBinding{
		Network: testNet, Threshold: threshold, ParentXpubs: xpubs,
	})
	require.NoError(t, err)
	for _, w := range ws {
		w.Settings = binding
	}
	return ws
}

// proposal builds a transaction spending one input owned by the fleet, plus the
// envelope and the instruction that decided on it.
func proposal(t *testing.T, ws []*wallets.Wallet, accountIndex uint32, chain uint8, index uint32) (csp.Envelope, []byte, csp.Instruction, []byte) {
	t.Helper()
	binding, err := ws[0].BTCBindingOf()
	require.NoError(t, err)
	params, err := binding.Params()
	require.NoError(t, err)

	acct, err := address.DeriveAccountXpubs(binding.ParentXpubs, accountIndex, params)
	require.NoError(t, err)
	_, witnessScript, _, err := address.Derive(acct, binding.Threshold, address.Chain(chain), index, params)
	require.NoError(t, err)

	prevTxid := chainhash.Hash{0x77}
	tx := wire.NewMsgTx(3)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&prevTxid, 0), nil, nil))
	tx.AddTxOut(wire.NewTxOut(inputValue-10_000, []byte{0x00, 0x14, 0x01}))

	var buf bytes.Buffer
	require.NoError(t, tx.SerializeNoWitness(&buf))

	env := csp.Envelope{
		ProposerAddress: proposerAddress(),
		Version:         1, WalletID: [32]byte{0x01}, SourceID: [32]byte{0x02},
		AccountIndex: accountIndex, SequencePosition: 0, EligibleGeneration: 1,
		InstructionType: 0, PaymentCount: 1, AnchorIndex: 0, Nonce: 0, Attempt: 0,
		RawUnsignedTx: buf.Bytes(),
		Inputs: []csp.Input{
			{Txid: prevTxid, Vout: 0, ValueSat: uint64(inputValue), Chain: chain, Index: index},
		},
	}
	// The machine is handed the PACKAGE — the envelope followed by the proposer's
	// signature over it — because binding the package is what checks that
	// signature. Handing it a bare envelope would leave the one thing that says
	// who vouched for the proposal unverified.
	pkg := packOf(t, env)
	instr := csp.Instruction{
		WalletID: env.WalletID, SourceID: env.SourceID, AccountIndex: env.AccountIndex,
		SequencePosition: env.SequencePosition, Attempt: env.Attempt,
		AnchorIndex: env.AnchorIndex, Nonce: env.Nonce,
		PackageHash: crypto.Keccak256Hash(pkg),
	}
	return env, pkg, instr, witnessScript
}

// proposerKey signs the packages these tests store; fixed so the address it
// recovers to is stable, which is what the envelope has to name.
var proposerKey, _ = crypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe512961708279e94e4c1a0f4f0f8f8f")

func proposerAddress() common.Address {
	return crypto.PubkeyToAddress(proposerKey.PublicKey)
}

// packOf builds what the DAL stores and the machine binds: envelope ‖ proposer
// signature over the envelope's hash.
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

// The property that matters: k independent machines sign, the facilitator
// assembles, and Bitcoin's own script engine accepts the result.
func TestTwoOfThreeWitnessVerifiesUnderTheScriptEngine(t *testing.T) {
	ws := fleet(t, 3, 2)
	env, pkg, instr, witnessScript := proposal(t, ws, 0, 0, 0)

	// Each machine signs independently, knowing nothing of the others' output.
	perMachine := make([][]wallets.BTCInputSignature, len(ws))
	for i, w := range ws {
		sigs, err := w.SignBTCBatch(instr, pkg, testChainID)
		require.NoError(t, err, "machine %d", i)
		require.Len(t, sigs, 1)
		perMachine[i] = sigs
	}

	// CHECKMULTISIG requires signatures in the same relative order as the
	// pubkeys in the script, and BIP-67 sorted those by serialized pubkey — an
	// order unrelated to machine identity. Assemble by script position.
	pubOrder := pubkeyOrder(t, witnessScript)
	contributions := make([]contribution, 0, len(ws))
	for _, sigs := range perMachine {
		pos, ok := pubOrder[string(sigs[0].PubKey)]
		require.True(t, ok, "a machine signed with a key that is not in the script")
		contributions = append(contributions, contribution{pos: pos, sig: sigs[0].Signature})
	}
	// Take two of the three, lowest script position first.
	sortByPos(contributions)
	use := contributions[:2]

	witness := wire.TxWitness{nil} // CHECKMULTISIG's off-by-one dummy
	for _, c := range use {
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

// Substituting the envelope must be refused before any key is touched.
func TestSignRefusesAnUnboundEnvelope(t *testing.T) {
	ws := fleet(t, 3, 2)
	env, _, instr, _ := proposal(t, ws, 0, 0, 0)

	tampered := env
	tampered.RawUnsignedTx = append(append([]byte{}, env.RawUnsignedTx...), 0x00)
	_, err := ws[0].SignBTCBatch(instr, packOf(t, tampered), testChainID)
	assert.Error(t, err, "signed an envelope the instruction did not decide on")
}

// A machine with no provisioned binding cannot derive the witness script, so it
// cannot prove the wallet owns the input. It must refuse rather than guess.
func TestSignRefusesWithoutABinding(t *testing.T) {
	ws := fleet(t, 3, 2)
	_, pkg, instr, _ := proposal(t, ws, 0, 0, 0)

	ws[0].Settings = nil
	_, err := ws[0].SignBTCBatch(instr, pkg, testChainID)
	assert.Error(t, err, "signed without a provisioned binding")
}

// The envelope's coordinates and the transaction's outpoints must describe the
// same inputs, or the value being signed over belongs to a different input.
func TestSignRefusesWhenOutpointsDisagree(t *testing.T) {
	ws := fleet(t, 3, 2)
	env, _, instr, _ := proposal(t, ws, 0, 0, 0)

	mismatched := env
	mismatched.Inputs = []csp.Input{{
		Txid: [32]byte{0x99}, Vout: 0, ValueSat: uint64(inputValue), Chain: 0, Index: 0,
	}}
	mismatchedPkg := packOf(t, mismatched)
	instr.PackageHash = crypto.Keccak256Hash(mismatchedPkg) // rebind, so only the outpoint disagreement remains

	_, err := ws[0].SignBTCBatch(instr, mismatchedPkg, testChainID)
	assert.Error(t, err, "signed an input the transaction does not spend")
}

// Different addresses use different keys, so the same fleet signing at other
// coordinates must produce different signatures.
func TestSignUsesThePerInputKey(t *testing.T) {
	ws := fleet(t, 3, 2)

	_, pkgA, instrA, _ := proposal(t, ws, 0, 0, 0)
	sigA, err := ws[0].SignBTCBatch(instrA, pkgA, testChainID)
	require.NoError(t, err)

	_, pkgB, instrB, _ := proposal(t, ws, 0, 1, 4)
	sigB, err := ws[0].SignBTCBatch(instrB, pkgB, testChainID)
	require.NoError(t, err)

	assert.NotEqual(t, sigA[0].PubKey, sigB[0].PubKey,
		"the same key was used for two different derivation paths")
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

// One published parent serves every account: the account level is a
// NON-HARDENED child, adopted precisely so a single published xpub covers all
// of them. So a proposal naming a different account must still be signable, and
// must produce a different witness script — a machine that ignored the account
// coordinate would sign for the wrong address and the signatures would verify
// against nothing.
func TestASecondAccountDerivesItsOwnScript(t *testing.T) {
	ws := fleet(t, 3, 2)

	_, _, _, scriptAcct0 := proposal(t, ws, 0, 0, 0)
	envA1, pkgA1, instrA1, scriptAcct1 := proposal(t, ws, 1, 0, 0)

	require.NotEqual(t, scriptAcct0, scriptAcct1,
		"two accounts under one parent must not share a witness script")

	// And it is genuinely signable, not merely different.
	for i, w := range ws {
		sigs, err := w.SignBTCBatch(instrA1, pkgA1, testChainID)
		require.NoError(t, err, "machine %d must sign for account 1", i)
		require.Len(t, sigs, len(envA1.Inputs))
	}
}
