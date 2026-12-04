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
	env    csp.Envelope
	tx     *wire.MsgTx
	coin   uint32
	params *chaincfg.Params
	// acct is the signing set's keys at the envelope's account index.
	acct *account.AccountKeySet
	// kind is the kind of transaction signed
	kind uint8
	// scripts are the inputs' witness scripts and signer keys.
	scripts []csp.InputScript
}

// ParseProposal binds a proposal package to its finalized instruction and
// returns the proposal it carries, checked as the kind of transaction the
// command signs. It checks everything that does not depend on a signing key;
// CheckProposal checks the key.
func ParseProposal(command op.Command, instr csp.Instruction, raw []byte, chainID uint64) (*Proposal, error) {
	// Bind the package to the finalized instruction. Decoding validates the
	// signing set, and binding holds every key of it to the account the chain
	// names.
	env, err := instr.BindPackage(raw, chainID)
	if err != nil {
		return nil, err
	}
	kind, err := csp.SignedKindOf(command, instr.Attempt)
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

	wallet, err := account.NewWalletKeySet(env.PublicKeys, env.Threshold, params)
	if err != nil {
		return nil, fmt.Errorf("validating the signing set: %w", err)
	}
	acct, err := wallet.AccountKeySet(env.AccountIndex)
	if err != nil {
		return nil, fmt.Errorf("deriving the account keys: %w", err)
	}
	p := &Proposal{
		env:    env,
		tx:     tx,
		coin:   coin,
		params: params,
		acct:   acct,
		kind:   kind,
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

// checkKind checks the transaction against the kind signed. Only an escrow
// create creates an escrow: the envelope's Escrow holds the terms of the escrow
// it pays into, exactly once, and is zero for a payment or a consolidation, a
// consolidation paying only the wallet. Any kind may spend expired escrows,
// whose terms are the envelope's SpentEscrows and whose witness scripts are
// built from them (csp.Envelope.InputScripts).
func (p *Proposal) checkKind() error {
	env := p.env
	if p.kind == csp.KindEscrowCreate {
		if escrow.IsZero(env.Escrow) {
			return errors.New("an escrow create carries no terms for the escrow it creates")
		}
		return p.checkEscrowOutput()
	}
	if !escrow.IsZero(env.Escrow) {
		return errors.New("a payment or consolidation carries terms for an escrow to create; only an escrow create creates one")
	}
	if p.kind == csp.KindConsolidation {
		return p.checkConsolidation()
	}
	return nil
}

// checkEscrowOutput checks that the transaction pays exactly once into the
// escrow its terms and the wallet's keys define.
func (p *Proposal) checkEscrowOutput() error {
	script, err := escrow.ForAccountKeySet(p.acct, p.env.Escrow)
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

// checkConsolidation checks a consolidation, which a nullified escrow create's
// transaction also is: it opens with the batch prefix for the lane its
// commitment names (batch.Outputs.CheckPrefixLayout) and merges the wallet's
// coins into its change address (csp.CheckConsolidation). Like the fee, the
// fee-bump output's value is not bounded: both depend on governed parameters
// the instruction does not carry.
func (p *Proposal) checkConsolidation() error {
	env := p.env
	c, err := env.Commitment()
	if err != nil {
		return err
	}
	anchor, err := p.pkScriptAt(account.External, c.AnchorIndex)
	if err != nil {
		return err
	}
	change, err := p.pkScriptAt(account.ChangeChain, account.ChangeIndex)
	if err != nil {
		return err
	}
	raw := batch.FromMsgTx(p.tx)
	outputs, err := batch.ParseOutputs(raw, change)
	if err != nil {
		return err
	}
	if err := outputs.CheckPrefixLayout(anchor, c.Nonce); err != nil {
		return err
	}
	return csp.CheckConsolidation(env, raw, change)
}

// pkScriptAt returns the scriptPubKey of the account's k-of-n at the given
// coordinates.
func (p *Proposal) pkScriptAt(chain account.Chain, index uint32) ([]byte, error) {
	script, _, err := p.acct.Script(chain, index)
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
			account.Purpose, p.coin, len(p.env.PublicKeys))
	}
	return nil
}

// TxID returns the ID of the proposal's transaction, in internal byte order.
func (p *Proposal) TxID() chainhash.Hash { return p.env.TxID() }

// Coin returns the SLIP-44 coin type of the proposal's keys, the coin' level of
// m/87'/coin' that every key of its signing set is under.
func (p *Proposal) Coin() uint32 { return p.coin }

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
		key, err := deriveKey(seed, p.params, p.env.AccountIndex, in.Chain, in.Index)
		if err != nil {
			return nil, fmt.Errorf("deriving the key of input %d: %w", i, err)
		}
		sig, pub, err := signInput(&key, sighash)
		key.zero()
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
