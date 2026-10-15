package btc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/flare-foundation/go-flare-common/pkg/btc/address"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/btc/htlc"
	"github.com/flare-foundation/go-flare-common/pkg/btc/witness"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
)

// Proposal is a proposed transaction bound to its finalized instruction by
// ParseProposal.
type Proposal struct {
	env          csp.Envelope
	tx           *wire.MsgTx
	coin         uint32
	params       *chaincfg.Params
	accountXpubs []string
	threshold    int
	// kind is the kind of transaction signed, the one the command dispatches.
	// It is the envelope's InstructionType except for a nullified escrow
	// operation, which keeps its escrow kind and is signed as a consolidation.
	kind uint8
	// escrowScript is the witness script of the escrow input, if any.
	escrowScript []byte
}

// Instruction kinds of an envelope, numbered as ICspInstructions.InstructionKind.
const (
	kindPayment uint8 = iota
	kindConsolidation
	kindEscrowCreate
	kindEscrowReclaim
)

// commandKinds maps each proposal command to the instruction kind dispatched
// under it.
var commandKinds = map[op.Command]uint8{
	op.Pay:           kindPayment,
	op.Reissue:       kindPayment,
	op.Consolidate:   kindConsolidation,
	op.EscrowCreate:  kindEscrowCreate,
	op.EscrowReclaim: kindEscrowReclaim,
}

// ParseProposal binds a proposal package to its finalized instruction and
// returns the proposal it carries. It checks everything that does not depend on
// a signing key, including that the proposal is of the kind the command
// dispatches; CheckProposal checks the key.
func ParseProposal(command op.Command, instr csp.Instruction, raw []byte, chainID uint64) (*Proposal, error) {
	// Bind the package to the finalized instruction. Decoding validates the
	// signing set.
	env, err := instr.BindPackage(raw, chainID)
	if err != nil {
		return nil, err
	}
	kind, err := checkCommand(command, env)
	if err != nil {
		return nil, err
	}

	coin, err := env.CoinType()
	if err != nil {
		return nil, err
	}
	// Key parameters only; no address is encoded, so one test network serves
	// for all.
	params, err := csp.KeyParamsForCoinType(coin)
	if err != nil {
		return nil, err
	}

	tx, err := decodeNonWitnessTx(env.RawUnsignedTx)
	if err != nil {
		return nil, err
	}
	if len(tx.TxIn) != len(env.Inputs) {
		return nil, fmt.Errorf("transaction has %d inputs but the envelope describes %d",
			len(tx.TxIn), len(env.Inputs))
	}

	parentXpubs := env.XpubStrings()
	accountXpubs, err := address.DeriveAccountXpubs(parentXpubs, env.AccountIndex, params)
	if err != nil {
		return nil, fmt.Errorf("deriving account xpubs: %w", err)
	}
	p := &Proposal{
		env:          env,
		tx:           tx,
		coin:         coin,
		params:       params,
		accountXpubs: accountXpubs,
		threshold:    int(env.Threshold),
		kind:         kind,
	}
	if err := p.checkAccount(instr.SourceId, instr.AccountHash); err != nil {
		return nil, err
	}

	for i, input := range env.Inputs {
		if tx.TxIn[i].PreviousOutPoint.Hash != input.Txid || tx.TxIn[i].PreviousOutPoint.Index != input.Vout {
			return nil, fmt.Errorf("input %d: the envelope describes a different outpoint than the transaction spends", i)
		}
		if input.Index >= hdkeychain.HardenedKeyStart {
			return nil, fmt.Errorf("input %d: address index %d is in the hardened range", i, input.Index)
		}
	}
	// parse escrow script according to the instruction type or deny if not aligned
	if err := p.parseEscrow(parentXpubs); err != nil {
		return nil, err
	}
	return p, nil
}

// checkCommand checks that the envelope is of the kind dispatched under the
// command, and returns the kind of transaction signed. A payment's first
// attempt is dispatched under Pay and its later attempts under Reissue.
//
// A nullified escrow create or reclaim is dispatched under Consolidate: its
// transaction is a consolidation, while its envelope keeps the escrow's kind,
// as its instruction record does. Consolidate therefore also accepts an escrow
// kind, and the proposal is signed as the consolidation the command names.
func checkCommand(command op.Command, env csp.Envelope) (uint8, error) {
	kind, ok := commandKinds[command]
	if !ok {
		return 0, fmt.Errorf("%s is not a bitcoin proposal command", command)
	}
	nullifiedEscrow := command == op.Consolidate &&
		(env.InstructionType == kindEscrowCreate || env.InstructionType == kindEscrowReclaim)
	if env.InstructionType != kind && !nullifiedEscrow {
		return 0, fmt.Errorf("%s dispatches instruction kind %d, but the envelope is kind %d",
			command, kind, env.InstructionType)
	}
	if kind == kindPayment && (command == op.Pay) != (env.Attempt == 0) {
		return 0, fmt.Errorf("%s does not dispatch attempt %d", command, env.Attempt)
	}
	return kind, nil
}

// accountNetworks lists, per coin type, the networks whose address encoding an
// account's registered address may use. The keys name only the coin, and the
// test networks share it: testnet and signet encode as tb1, regtest as bcrt1.
var accountNetworks = map[uint32][]*chaincfg.Params{
	csp.CoinTypeBitcoin: {&chaincfg.MainNetParams},
	csp.CoinTypeTestnet: {&chaincfg.TestNet3Params, &chaincfg.RegressionNetParams},
}

// checkAccount holds the envelope's signing set to the chain. The account's
// registered address is its anchor 0, the P2WSH multisig at external index 0
// of the wallet's keys at the account index (BtcAccountConfigured), and the
// instruction's accountHash, which the chain puts there, is
// keccak256(abi.encode(sourceId, accountAddress)). Deriving that address from
// the envelope's keys and requiring its hash makes every key in the set the
// wallet's, which this machine could otherwise confirm only for its own: a
// different set would derive another account, and could send change to a
// multisig someone else controls.
func (p *Proposal) checkAccount(sourceID, accountHash [32]byte) error {
	_, script, _, err := address.Derive(p.accountXpubs, p.threshold, address.External, 0, p.params)
	if err != nil {
		return fmt.Errorf("deriving the account address: %w", err)
	}
	h := sha256.Sum256(script)
	for _, net := range accountNetworks[p.coin] {
		a, err := btcutil.NewAddressWitnessScriptHash(h[:], net)
		if err != nil {
			return fmt.Errorf("encoding the account address: %w", err)
		}
		if csp.AccountHashOf(sourceID, a.EncodeAddress()) == accountHash {
			return nil
		}
	}
	return errors.New("the envelope's signing keys do not derive the account the instruction names")
}

// parseEscrow checks the proposal's escrow against its kind: a payment or a
// consolidation has none, an escrow create pays into it once, and an escrow
// reclaim spends it. For a reclaim it sets the escrow input's witness script.
func (p *Proposal) parseEscrow(parentXpubs []string) error {
	env := p.env
	// Decoding allows at most one escrow input.
	inputEscrowIndex := slices.IndexFunc(env.Inputs, func(input csp.Input) bool { return input.IsEscrow })
	switch p.kind {
	case kindEscrowCreate:
		if inputEscrowIndex >= 0 {
			return fmt.Errorf("input %d: an escrow create spends an escrow", inputEscrowIndex)
		}
		if !hasEscrowTerms(env.Escrow) {
			return errors.New("an escrow create carries no escrow terms")
		}
	case kindEscrowReclaim:
		if inputEscrowIndex < 0 {
			return errors.New("an escrow reclaim spends no escrow")
		}
	case kindConsolidation:
		if env.InstructionType != kindConsolidation {
			// A nullified escrow operation.
			return p.checkVoid()
		}
		fallthrough
	default:
		// pay, reissue and consolidate should not have any escrow
		if inputEscrowIndex >= 0 || hasEscrowTerms(env.Escrow) {
			return errors.New("a payment or consolidation carries an escrow")
		}
		return nil
	}

	script, _, err := htlc.ForWallet(
		parentXpubs,
		env.AccountIndex,
		p.threshold,
		htlc.Terms{
			PreimageHash:    env.Escrow.PreimageHash,
			CustodianPubKey: env.Escrow.CounterpartyPubKey,
			Timeout:         int64(env.Escrow.ExpiresAt),
			Chain:           address.Chain(csp.EscrowTimeoutChain),
			Index:           csp.EscrowTimeoutIndex,
		},
		p.params,
	)
	if err != nil {
		return fmt.Errorf("rebuilding the escrow script: %w", err)
	}
	if p.kind == kindEscrowReclaim {
		// The escrow input is spent through the HTLC's timeout branch, the
		// wallet's k-of-n.
		p.escrowScript = script
		return nil
	}

	pkScript, err := p2wshScript(script)
	if err != nil {
		return fmt.Errorf("building the escrow scriptPubKey: %w", err)
	}
	n := 0
	for _, out := range p.tx.TxOut {
		if bytes.Equal(out.PkScript, pkScript) {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("the transaction pays into the escrow %d times, want once", n)
	}
	return nil
}

// prefixOutputs is the number of outputs every batch opens with: the next
// anchor, the fee-bump output and the nonce OP_RETURN.
const prefixOutputs = 3

// checkVoid checks a nullified escrow operation's transaction, a consolidation
// of the wallet's own coins: it spends no escrow, carries no escrow terms and
// declares no payments, every output after the prefix pays the account's
// change address (1/0), there is at least one, and fewer of them than inputs.
// A nullified reclaim leaves its HTLC unspent, and a nullified create funds
// none. The verifiers judge it by the same rule.
func (p *Proposal) checkVoid() error {
	env := p.env
	if slices.ContainsFunc(env.Inputs, func(in csp.Input) bool { return in.IsEscrow }) || hasEscrowTerms(env.Escrow) {
		return errors.New("a nullified escrow operation carries an escrow")
	}
	if env.PaymentCount != 0 {
		return fmt.Errorf("a nullified escrow operation declares %d payments", env.PaymentCount)
	}
	_, changeScript, _, err := address.Derive(p.accountXpubs, p.threshold, address.Internal, 0, p.params)
	if err != nil {
		return fmt.Errorf("deriving the change script: %w", err)
	}
	changePkScript, err := p2wshScript(changeScript)
	if err != nil {
		return fmt.Errorf("building the change scriptPubKey: %w", err)
	}
	consolidated := 0
	for i := prefixOutputs; i < len(p.tx.TxOut); i++ {
		if !bytes.Equal(p.tx.TxOut[i].PkScript, changePkScript) {
			return fmt.Errorf("output %d of a nullified escrow operation does not pay the wallet's change address", i)
		}
		consolidated++
	}
	if consolidated == 0 {
		return errors.New("a nullified escrow operation creates no output for the wallet")
	}
	if consolidated >= len(env.Inputs) {
		return fmt.Errorf("a nullified escrow operation is not a consolidation: %d inputs into %d outputs",
			len(env.Inputs), consolidated)
	}
	return nil
}

// hasEscrowTerms reports whether the envelope carries escrow terms.
func hasEscrowTerms(e csp.Escrow) bool {
	return e.PreimageHash != [32]byte{} || len(e.CounterpartyPubKey) > 0 || e.ExpiresAt != 0
}

// CheckProposal checks that the key with the given seed and chain parameters
// can sign the proposal: it is under the proposal's coin and in its signing set.
func CheckProposal(seed []byte, keyParams *chaincfg.Params, p *Proposal) error {
	if want := coinType(keyParams); p.coin != want {
		return fmt.Errorf("the proposal's keys are under coin %d', but this key is under coin %d'", p.coin, want)
	}
	minePK, err := PubKey(seed, p.params)
	if err != nil {
		return fmt.Errorf("deriving this machine's wallet key: %w", err)
	}
	minePKRaw, err := csp.DecodeXpub(minePK)
	if err != nil {
		return fmt.Errorf("decoding this machine's wallet key: %w", err)
	}
	if !slices.ContainsFunc(p.env.ParentXpubs, func(k []byte) bool { return bytes.Equal(k, minePKRaw) }) {
		return fmt.Errorf("this machine's m/%d'/%d' key is not among the envelope's %d signing keys",
			Purpose, p.coin, len(p.env.ParentXpubs))
	}
	return nil
}

// Txid returns the ID of the proposal's transaction, in internal byte order.
func (p *Proposal) Txid() [32]byte { return csp.TxidOf(p.env) }

// SignProposal signs each input of the proposal's transaction with the key of
// the given seed, which must have passed CheckProposal for it. It returns
// signatures only; the witness is assembled by the facilitator. It stops when
// ctx is done.
func SignProposal(ctx context.Context, seed []byte, p *Proposal) ([]witness.InputSignature, error) {
	prevouts := txscript.NewMultiPrevOutFetcher(nil)
	scripts := make([][]byte, len(p.env.Inputs))
	for i, in := range p.env.Inputs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		witnessScript := p.escrowScript
		if !in.IsEscrow {
			var derr error
			_, witnessScript, _, derr = address.Derive(
				p.accountXpubs, p.threshold, address.Chain(in.Chain), in.Index, p.params)
			if derr != nil {
				return nil, fmt.Errorf("deriving witness script for input %d: %w", i, derr)
			}
		}
		scripts[i] = witnessScript

		pkScript, perr := p2wshScript(witnessScript)
		if perr != nil {
			return nil, fmt.Errorf("building scriptPubKey for input %d: %w", i, perr)
		}
		prevouts.AddPrevOut(p.tx.TxIn[i].PreviousOutPoint, wire.NewTxOut(int64(in.ValueSat), pkScript))
	}

	sigHashes := txscript.NewTxSigHashes(p.tx, prevouts)
	out := make([]witness.InputSignature, 0, len(p.env.Inputs))
	for i, in := range p.env.Inputs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sighash, herr := txscript.CalcWitnessSigHash(
			scripts[i], sigHashes, txscript.SigHashAll, p.tx, i, int64(in.ValueSat))
		if herr != nil {
			return nil, fmt.Errorf("computing sighash for input %d: %w", i, herr)
		}
		sig, pub, serr := signInput(seed, p.params, p.env.AccountIndex, in.Chain, in.Index, sighash)
		if serr != nil {
			return nil, fmt.Errorf("signing input %d: %w", i, serr)
		}
		out = append(out, witness.InputSignature{Index: i, Signature: sig, PubKey: pub})
	}
	return out, nil
}

// p2wshScript returns the P2WSH scriptPubKey of a witness script.
func p2wshScript(witnessScript []byte) ([]byte, error) {
	h := sha256.Sum256(witnessScript)
	return txscript.NewScriptBuilder().AddOp(txscript.OP_0).AddData(h[:]).Script()
}

// decodeNonWitnessTx parses the envelope's transaction, which is in its
// non-witness serialization.
func decodeNonWitnessTx(raw []byte) (*wire.MsgTx, error) {
	var tx wire.MsgTx
	if err := tx.DeserializeNoWitness(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("decoding unsigned transaction: %w", err)
	}
	if len(tx.TxIn) == 0 {
		return nil, errors.New("unsigned transaction has no inputs")
	}
	return &tx, nil
}
