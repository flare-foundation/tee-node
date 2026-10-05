package wallets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/flare-foundation/go-flare-common/pkg/btc/address"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/btc/htlc"
)

// BTCInputSignature is this machine's signature for one input.
type BTCInputSignature struct {
	// Index is the input's position in the transaction.
	Index int
	// Signature is DER-encoded, without the sighash type byte.
	Signature []byte
	// PubKey is the compressed public key of the input's signing key.
	PubKey []byte
}

// BTCBatch is a proposed batch that passed CheckBTCBatch.
type BTCBatch struct {
	env          csp.Envelope
	tx           *wire.MsgTx
	params       *chaincfg.Params
	accountXpubs []string
	threshold    int
	// escrowScript is the witness script of the escrow input, if any.
	escrowScript []byte
}

// CheckBTCBatch validates a proposed batch and returns it for SignBTCBatch.
func (w *Wallet) CheckBTCBatch(instr csp.Instruction, raw []byte, chainID uint64) (*BTCBatch, error) {
	keyParams, err := w.btcParams()
	if err != nil {
		return nil, err
	}
	// Bind the package to the finalized instruction. Decoding validates the
	// signing set.
	env, err := instr.BindPackage(raw, chainID)
	if err != nil {
		return nil, err
	}

	// The signing keys' coin must be the one this key type names.
	coin, err := env.CoinType()
	if err != nil {
		return nil, err
	}
	if want := btcCoinType(keyParams); coin != want {
		return nil, fmt.Errorf("the proposal's keys are under coin %d', but this is a %s key, coin %d'",
			coin, keyTypeName(w.KeyType), want)
	}
	// Key parameters only; no address is encoded, so one test network serves
	// for all.
	params, err := csp.KeyParamsForCoinType(coin)
	if err != nil {
		return nil, err
	}

	// This machine's key must be in the signing set.
	minePK, err := btcPublishedKey(w.PrivateKey, params)
	if err != nil {
		return nil, fmt.Errorf("deriving this machine's wallet key: %w", err)
	}
	minePKRaw, err := csp.DecodeXpub(minePK)
	if err != nil {
		return nil, fmt.Errorf("decoding this machine's wallet key: %w", err)
	}
	if !slices.ContainsFunc(env.ParentXpubs, func(k []byte) bool { return bytes.Equal(k, minePKRaw) }) {
		return nil, fmt.Errorf("this machine's m/%d'/%d' key is not among the envelope's %d signing keys",
			BTCPurpose, coin, len(env.ParentXpubs))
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
	b := &BTCBatch{env: env, tx: tx, params: params, accountXpubs: accountXpubs, threshold: int(env.Threshold)}

	for i, in := range env.Inputs {
		if tx.TxIn[i].PreviousOutPoint.Hash != in.Txid || tx.TxIn[i].PreviousOutPoint.Index != in.Vout {
			return nil, fmt.Errorf("input %d: the envelope describes a different outpoint than the transaction spends", i)
		}
		if in.Index >= hdkeychain.HardenedKeyStart {
			return nil, fmt.Errorf("input %d: address index %d is in the hardened range", i, in.Index)
		}
		if !in.IsEscrow {
			continue
		}
		// An escrow input is spent through the HTLC's timeout branch, the
		// wallet's k-of-n.
		b.escrowScript, _, err = htlc.ForWallet(parentXpubs, env.AccountIndex, b.threshold, htlc.Terms{
			PreimageHash:    env.Escrow.PreimageHash,
			CustodianPubKey: env.Escrow.CustodianPubKey,
			Timeout:         int64(env.Escrow.Timeout),
			Chain:           address.Chain(env.Escrow.Chain),
			Index:           env.Escrow.Index,
		}, params)
		if err != nil {
			return nil, fmt.Errorf("rebuilding the escrow script for input %d: %w", i, err)
		}
	}
	return b, nil
}

// Txid returns the ID of the batch's transaction, in internal byte order.
func (b *BTCBatch) Txid() [32]byte { return csp.TxidOf(b.env) }

// SignBTCBatch signs each input of a batch returned by w.CheckBTCBatch. It
// returns signatures only; the witness is assembled by the facilitator. It stops
// when ctx is done.
func (w *Wallet) SignBTCBatch(ctx context.Context, b *BTCBatch) ([]BTCInputSignature, error) {
	prevouts := txscript.NewMultiPrevOutFetcher(nil)
	scripts := make([][]byte, len(b.env.Inputs))
	for i, in := range b.env.Inputs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		witnessScript := b.escrowScript
		if !in.IsEscrow {
			var derr error
			_, witnessScript, _, derr = address.Derive(
				b.accountXpubs, b.threshold, address.Chain(in.Chain), in.Index, b.params)
			if derr != nil {
				return nil, fmt.Errorf("deriving witness script for input %d: %w", i, derr)
			}
		}
		scripts[i] = witnessScript

		pkScript, perr := p2wshScript(witnessScript)
		if perr != nil {
			return nil, fmt.Errorf("building scriptPubKey for input %d: %w", i, perr)
		}
		prevouts.AddPrevOut(b.tx.TxIn[i].PreviousOutPoint, wire.NewTxOut(int64(in.ValueSat), pkScript))
	}

	sigHashes := txscript.NewTxSigHashes(b.tx, prevouts)
	out := make([]BTCInputSignature, 0, len(b.env.Inputs))
	for i, in := range b.env.Inputs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sighash, herr := txscript.CalcWitnessSigHash(
			scripts[i], sigHashes, txscript.SigHashAll, b.tx, i, int64(in.ValueSat))
		if herr != nil {
			return nil, fmt.Errorf("computing sighash for input %d: %w", i, herr)
		}
		sig, serr := w.SignBTCInput(b.env.AccountIndex, in.Chain, in.Index, sighash)
		if serr != nil {
			return nil, fmt.Errorf("signing input %d: %w", i, serr)
		}
		pub, perr := w.BTCPubKey(b.env.AccountIndex, in.Chain, in.Index)
		if perr != nil {
			return nil, fmt.Errorf("public key for input %d: %w", i, perr)
		}
		out = append(out, BTCInputSignature{Index: i, Signature: sig, PubKey: pub})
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
