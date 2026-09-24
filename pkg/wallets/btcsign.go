package wallets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/flare-foundation/go-flare-common/pkg/btc/address"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/btc/htlc"

	"github.com/flare-foundation/fcc-node/pkg/btcenvelope"
)

// BTCInputSignature is one machine's contribution for one input.
type BTCInputSignature struct {
	// Index is the input's position in the transaction. Carried explicitly so
	// the assembler never has to infer it from array position.
	Index int
	// Signature is DER-encoded WITHOUT the sighash type byte. The assembler
	// appends it when building the witness, which keeps the byte a property of
	// how the signature is used rather than of the signature itself.
	Signature []byte
	// PubKey is the compressed public key this signature verifies under —
	// the key at this input's derivation coordinates, not the wallet key.
	PubKey []byte
}

// BTCBatch is a proposed batch that passed CheckBTCBatch, with what signing
// needs from it already derived.
type BTCBatch struct {
	env          btcenvelope.Envelope
	tx           *wire.MsgTx
	coin         uint32
	accountXpubs []string
	threshold    int
	// escrowScript is the witness script of the batch's escrow input, if it
	// has one. There is at most one, so it is built here once.
	escrowScript []byte
}

// CheckBTCBatch makes every check signing a proposed batch needs, and returns
// the batch for SignBTCBatch.
func (w *Wallet) CheckBTCBatch(instr csp.Instruction, raw []byte, chainID uint64) (*BTCBatch, error) {
	if w.SigningAlgo != BTCSignAlgo {
		return nil, errors.New("wallet is not a bitcoin wallet")
	}
	// Is this the proposal the chain decided on? Everything after this point
	// trusts its contents, so this is the gate that earns it — and binding the
	// PACKAGE means the proposer's own signature is checked here too, not only
	// the bytes' hash.
	env, err := btcenvelope.BindPackage(instr, raw, chainID)
	if err != nil {
		return nil, err
	}

	// The source selects the coin level, the one step between the published
	// key and the account that depends on the network.
	coin, err := BTCCoinType(common.Hash(env.SourceID))
	if err != nil {
		return nil, err
	}

	// A machine signs only for a set it belongs to. Its signature under any
	// other set would commit to a script that does not contain its key.
	mine, err := w.PubKey()
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(env.ParentXpubs, func(k []byte) bool { return bytes.Equal(k, mine) }) {
		return nil, errors.New("this machine's key is not among the envelope's signing keys")
	}

	tx, err := decodeNonWitnessTx(env.RawUnsignedTx)
	if err != nil {
		return nil, err
	}
	if len(tx.TxIn) != len(env.Inputs) {
		return nil, fmt.Errorf("transaction has %d inputs but the envelope describes %d",
			len(tx.TxIn), len(env.Inputs))
	}

	// The coin and account levels are public steps below each published key,
	// so the machine derives the other signers' keys exactly as they do.
	coinXpubs, err := btcCoinXpubs(env.ParentXpubs, coin)
	if err != nil {
		return nil, err
	}
	accountXpubs, err := address.DeriveAccountXpubs(coinXpubs, env.AccountIndex, btcHDParams)
	if err != nil {
		return nil, fmt.Errorf("deriving account xpubs: %w", err)
	}
	b := &BTCBatch{env: env, tx: tx, coin: coin, accountXpubs: accountXpubs, threshold: int(env.Threshold)}

	for i, in := range env.Inputs {
		// The outpoint the envelope claims must be the one the transaction
		// actually spends. A mismatch means the coordinates and the value being
		// signed over belong to different inputs.
		if tx.TxIn[i].PreviousOutPoint.Hash != in.Txid || tx.TxIn[i].PreviousOutPoint.Index != in.Vout {
			return nil, fmt.Errorf("input %d: the envelope describes a different outpoint than the transaction spends", i)
		}
		if in.Index >= hdkeychain.HardenedKeyStart {
			return nil, fmt.Errorf("input %d: address index %d is in the hardened range", i, in.Index)
		}
		if !in.IsEscrow {
			continue
		}
		// An escrow output is spent by its TIMEOUT branch, whose quorum is
		// this wallet's own k-of-n. So the key each machine signs with is
		// still the one at (Chain, Index) — only the script the sighash
		// commits to differs, and it is rebuilt here rather than taken from
		// the proposal.
		//
		// The multisig half comes from the signing set, exactly as an
		// ordinary input's does. Only the hash, the custodian and the
		// timeout come from the escrow terms, and a lie about any of them
		// produces a script that does not hash to the output being spent —
		// so the signature is useless rather than dangerous.
		b.escrowScript, _, err = htlc.ForWallet(coinXpubs, env.AccountIndex, b.threshold, htlc.Terms{
			PreimageHash:    env.Escrow.PreimageHash,
			CustodianPubKey: env.Escrow.CustodianPubKey,
			Timeout:         int64(env.Escrow.Timeout),
			Chain:           address.Chain(env.Escrow.Chain),
			Index:           env.Escrow.Index,
		}, btcHDParams)
		if err != nil {
			return nil, fmt.Errorf("rebuilding the escrow script for input %d: %w", i, err)
		}
	}
	return b, nil
}

// SignBTCBatch produces one signature per input of a proposed transaction.
//
// The machine does NOT assemble a witness. It cannot: a k-of-n witness needs k
// machines' signatures, and no single machine has the others'. Assembly is the
// facilitator's job, which is also why the sighash type byte is left off here.
//
// Every input is signed with a DIFFERENT key, at coordinates the envelope
// carries. The witness script is derived, not read: from the envelope's signing
// set, once the envelope is bound to the package the chain finalized, and only
// if this machine's own published key is part of that set.
//
// b is the batch w.CheckBTCBatch returned. A batch derives a script and signs
// for every input, so ctx is checked before each one: once the instruction's
// time is up, the work stops rather than running on for a result nobody will
// collect.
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
				b.accountXpubs, b.threshold, address.Chain(in.Chain), in.Index, btcHDParams)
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
		// BIP-143 commits to the spent VALUE, which is why the envelope must
		// carry it and why a lie about it is self-defeating: the signature
		// would be over a sighash no verifier recomputes.
		sighash, herr := txscript.CalcWitnessSigHash(
			scripts[i], sigHashes, txscript.SigHashAll, b.tx, i, int64(in.ValueSat))
		if herr != nil {
			return nil, fmt.Errorf("computing sighash for input %d: %w", i, herr)
		}
		sig, serr := w.SignBTCInput(b.coin, b.env.AccountIndex, in.Chain, in.Index, sighash)
		if serr != nil {
			return nil, fmt.Errorf("signing input %d: %w", i, serr)
		}
		pub, perr := w.BTCPubKey(b.coin, b.env.AccountIndex, in.Chain, in.Index)
		if perr != nil {
			return nil, fmt.Errorf("public key for input %d: %w", i, perr)
		}
		out = append(out, BTCInputSignature{Index: i, Signature: sig, PubKey: pub})
	}
	return out, nil
}

// p2wshScript is the witness-v0 scriptPubKey committing to a witness script.
func p2wshScript(witnessScript []byte) ([]byte, error) {
	h := sha256.Sum256(witnessScript)
	return txscript.NewScriptBuilder().AddOp(txscript.OP_0).AddData(h[:]).Script()
}

// decodeNonWitnessTx parses the envelope's transaction bytes.
//
// The envelope carries the NON-WITNESS serialization, which is also the txid
// preimage — so these bytes are exactly what the finalized proposal hash pins.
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
