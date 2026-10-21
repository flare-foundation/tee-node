package btc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/flare-foundation/go-flare-common/pkg/btc/account"
	"github.com/flare-foundation/go-flare-common/pkg/btc/batch"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/btc/escrow"
	"github.com/flare-foundation/go-flare-common/pkg/btc/multisig"
	"github.com/flare-foundation/go-flare-common/pkg/btc/utils"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
)

// Proposal is a proposed transaction bound to its finalized instruction by
// ParseProposal.
type Proposal struct {
	env          csp.Envelope
	tx           *wire.MsgTx
	coin         uint32
	params       *chaincfg.Params
	accountXpubs [][]byte
	threshold    int
	// kind is the kind of transaction signed, the one the command dispatches.
	// It is the envelope's InstructionKind except for a nullified escrow
	// operation, which keeps its escrow kind and is signed as a consolidation.
	kind uint8
	// scripts are the inputs' witness scripts and signer keys.
	scripts []csp.InputScript
}

// commandKinds maps each proposal command to the instruction kind dispatched
// under it.
var commandKinds = map[op.Command]uint8{
	op.Pay:           csp.KindPayment,
	op.Reissue:       csp.KindPayment,
	op.Consolidate:   csp.KindConsolidation,
	op.EscrowCreate:  csp.KindEscrowCreate,
	op.EscrowReclaim: csp.KindEscrowReclaim,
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
	params, err := account.KeyParamsForCoinType(coin)
	if err != nil {
		return nil, err
	}

	// Decoding checked that the transaction spends exactly the envelope's
	// inputs, in order.
	tx, err := env.Tx()
	if err != nil {
		return nil, err
	}

	accountXpubs, err := account.DeriveAccountXpubs(env.PublicKeys, env.AccountIndex, params)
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
	// Every input's witness script, an escrow input's included. Public
	// derivation refuses a hardened address index.
	if p.scripts, err = env.InputScripts(); err != nil {
		return nil, err
	}
	if err := p.checkKind(); err != nil {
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
		(env.InstructionKind == csp.KindEscrowCreate || env.InstructionKind == csp.KindEscrowReclaim)
	if env.InstructionKind != kind && !nullifiedEscrow {
		return 0, fmt.Errorf("%s dispatches instruction kind %d, but the envelope is kind %d",
			command, kind, env.InstructionKind)
	}
	if kind == csp.KindPayment && (command == op.Pay) != (env.Attempt == 0) {
		return 0, fmt.Errorf("%s does not dispatch attempt %d", command, env.Attempt)
	}
	return kind, nil
}

// checkAccount checks that the envelope's keys, threshold and account index
// derive the account the instruction names: the account's address, its anchor
// at external index 0, must hash to accountHash with sourceID. This holds every
// key of the signing set to the chain, not only this machine's.
func (p *Proposal) checkAccount(sourceID, accountHash [32]byte) error {
	script, _, err := account.DeriveScript(p.accountXpubs, p.threshold, account.External, 0, p.params)
	if err != nil {
		return fmt.Errorf("deriving the account address: %w", err)
	}
	nets, err := account.NetworksForCoinType(p.coin)
	if err != nil {
		return err
	}
	// The keys name only the coin; the account's address may be encoded for
	// any network of it.
	for _, net := range nets {
		a, err := utils.P2WSHAddress(script, net)
		if err != nil {
			return fmt.Errorf("encoding the account address: %w", err)
		}
		if csp.AccountHashOf(sourceID, a.EncodeAddress()) == accountHash {
			return nil
		}
	}
	return errors.New("the envelope's signing keys do not derive the account the instruction names")
}

// checkKind checks the transaction against the kind signed: an escrow create
// pays into its escrow once, an escrow reclaim spends its escrow, and a payment
// or a consolidation carries no escrow, a consolidation paying only the wallet.
func (p *Proposal) checkKind() error {
	env := p.env
	// Decoding allows at most one escrow input.
	escrowInput := slices.IndexFunc(env.Inputs, func(in csp.Input) bool { return in.IsEscrow })
	switch p.kind {
	case csp.KindEscrowCreate:
		if escrowInput >= 0 {
			return fmt.Errorf("input %d: an escrow create spends an escrow", escrowInput)
		}
		if escrow.IsZero(env.Escrow) {
			return errors.New("an escrow create carries no escrow terms")
		}
		return p.checkEscrowOutput()
	case csp.KindEscrowReclaim:
		if escrowInput < 0 {
			return errors.New("an escrow reclaim spends no escrow")
		}
		return nil
	}
	if escrowInput >= 0 || !escrow.IsZero(env.Escrow) {
		return errors.New("a payment or consolidation carries an escrow")
	}
	if p.kind == csp.KindConsolidation {
		return p.checkConsolidation()
	}
	return nil
}

// checkEscrowOutput checks that the transaction pays exactly once into the
// escrow its terms and the wallet's keys define.
func (p *Proposal) checkEscrowOutput() error {
	script, err := escrow.ForWallet(p.env.PublicKeys, p.env.AccountIndex, p.threshold, p.env.Escrow, p.params)
	if err != nil {
		return fmt.Errorf("building the escrow script: %w", err)
	}
	pkScript, err := utils.P2WSHScript(script)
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

// checkConsolidation checks a consolidation, which a nullified escrow
// operation's transaction also is. It declares no payments, opens with the
// batch prefix (the account's anchor, the fee-bump output and the envelope's
// nonce), and pays every later output to the account's change address (1/0),
// at least one and fewer than it has inputs. The verifiers judge it by the
// same rule.
func (p *Proposal) checkConsolidation() error {
	env := p.env
	if env.PaymentCount != 0 {
		return fmt.Errorf("a consolidation declares %d payments", env.PaymentCount)
	}
	anchor, err := p.pkScriptAt(account.External, env.AnchorIndex)
	if err != nil {
		return err
	}
	change, err := p.pkScriptAt(account.Internal, 0)
	if err != nil {
		return err
	}
	b, err := batch.Parse(batch.FromMsgTx(p.tx), change)
	if err != nil {
		return fmt.Errorf("parsing the consolidation's outputs: %w", err)
	}
	if !bytes.Equal(p.tx.TxOut[0].PkScript, anchor) {
		return fmt.Errorf("output 0 of a consolidation does not pay anchor %d", env.AnchorIndex)
	}
	if out := p.tx.TxOut[1]; !bytes.Equal(out.PkScript, batch.P2AScript()) || out.Value != batch.P2AValueSat {
		return errors.New("output 1 of a consolidation is not the fee-bump output")
	}
	if b.Nonce != env.Nonce {
		return fmt.Errorf("a consolidation carries nonce %d, but the envelope names %d", b.Nonce, env.Nonce)
	}
	if len(b.Groups) != 0 {
		return fmt.Errorf("a consolidation carries %d payment groups", len(b.Groups))
	}
	if len(b.Change) == 0 {
		return errors.New("a consolidation creates no output for the wallet")
	}
	if len(b.Change) >= len(env.Inputs) {
		return fmt.Errorf("the transaction is not a consolidation: %d inputs into %d outputs",
			len(env.Inputs), len(b.Change))
	}
	return nil
}

// pkScriptAt returns the scriptPubKey of the account's k-of-n at the given
// coordinates.
func (p *Proposal) pkScriptAt(chain account.Chain, index uint32) ([]byte, error) {
	script, _, err := account.DeriveScript(p.accountXpubs, p.threshold, chain, index, p.params)
	if err != nil {
		return nil, fmt.Errorf("deriving the script at %d/%d: %w", chain, index, err)
	}
	return utils.P2WSHScript(script)
}

// CheckProposal checks that the key with the given seed and chain parameters
// can sign the proposal: it is under the proposal's coin and in its signing set.
func CheckProposal(seed []byte, keyParams *chaincfg.Params, p *Proposal) error {
	want, err := account.CoinTypeFor(keyParams)
	if err != nil {
		return err
	}
	if p.coin != want {
		return fmt.Errorf("the proposal's keys are under coin %d', but this key is under coin %d'", p.coin, want)
	}
	minePK, err := PubKey(seed, p.params)
	if err != nil {
		return fmt.Errorf("deriving this machine's wallet key: %w", err)
	}
	// The envelope carries the keys as the registry publishes them, the
	// serialization PubKey returns, so they compare byte for byte.
	if !slices.ContainsFunc(p.env.PublicKeys, func(k []byte) bool { return bytes.Equal(k, minePK) }) {
		return fmt.Errorf("this machine's m/%d'/%d' key is not among the envelope's %d signing keys",
			Purpose, p.coin, len(p.env.PublicKeys))
	}
	return nil
}

// TxID returns the ID of the proposal's transaction, in internal byte order.
func (p *Proposal) TxID() chainhash.Hash { return p.env.TxID() }

// SignProposal signs each input of the proposal's transaction with the key of
// the given seed, which must have passed CheckProposal for it. It returns
// signatures only; the witness is assembled by the facilitator. It stops when
// ctx is done.
func SignProposal(ctx context.Context, seed []byte, p *Proposal) ([]multisig.InputSignature, error) {
	hasher := utils.NewWitnessSigHasher(p.tx)
	out := make([]multisig.InputSignature, 0, len(p.env.Inputs))
	for i, in := range p.env.Inputs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sighash, err := hasher.SigHash(i, p.scripts[i].WitnessScript, in.ValueSat)
		if err != nil {
			return nil, fmt.Errorf("computing the sighash of input %d: %w", i, err)
		}
		sig, pub, err := signInput(seed, p.params, p.env.AccountIndex, in.Chain, in.Index, sighash)
		if err != nil {
			return nil, fmt.Errorf("signing input %d: %w", i, err)
		}
		if !slices.ContainsFunc(p.scripts[i].SignerKeys, func(k []byte) bool { return bytes.Equal(k, pub) }) {
			return nil, fmt.Errorf("input %d: the signing key is not one of the input script's keys", i)
		}
		out = append(out, multisig.InputSignature{Index: i, Signature: sig, PubKey: pub})
	}
	return out, nil
}
