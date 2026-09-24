package signutils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	walletstorage "github.com/flare-foundation/fcc-node/internal/wallets"
	"github.com/flare-foundation/fcc-node/pkg/btcenvelope"
	"github.com/flare-foundation/fcc-node/pkg/processorutils"
	publicwallets "github.com/flare-foundation/fcc-node/pkg/wallets"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/policy"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"

	"github.com/flare-foundation/fcc-node/pkg/types"
)

// BTCSignResponse is what the machine returns for a signed batch: one
// signature per input, per key it holds.
//
// It is not a signed transaction, because a machine cannot produce one — the
// witness needs k machines and no machine has the others' signatures. The
// facilitator assembles.
type BTCSignResponse struct {
	Txid       common.Hash            `json:"txid"`
	Signatures []BTCSignatureResponse `json:"signatures"`
}

// BTCSignatureResponse is one input's signature.
type BTCSignatureResponse struct {
	KeyID     uint64        `json:"keyId"`
	Index     int           `json:"index"`
	Signature hexutil.Bytes `json:"signature"`
	PubKey    hexutil.Bytes `json:"pubKey"`
}

// SignBTCPayment signs a settled CSP batch.
//
// Two payloads arrive together and neither is sufficient alone. OriginalMessage
// is what the CHAIN decided — account, sequence position, attempt, anchor,
// nonce, proposal hash — and it is small and finalized. AdditionalFixedMessage
// is the envelope the data providers fetched from the DAL, carrying the
// transaction itself, and it is large and untrusted. The proposal hash is what
// joins them, and SignBTCBatch refuses to proceed unless it does.
//
// Unlike the XRPL path there is no fee schedule and no delayed re-signing:
// Bitcoin escalates fees through the fee-bumper's P2A child RBF, so a batch is
// signed exactly once per attempt.
//
// Every key checks the batch at both Threshold and End, since End reports
// whether the Threshold step went through; only Threshold signs it.
func (p *Processor) SignBTCPayment(
	ctx context.Context,
	submissionTag types.SubmissionTag,
	dataFixed *instruction.DataFixed,
	_ []hexutil.Bytes,
	_ []common.Address,
	_ *policy.SigningPolicy,
) ([]byte, []byte, error) {
	instr, err := csp.DecodeInstruction(dataFixed.OriginalMessage)
	if err != nil {
		return nil, nil, err
	}
	if len(dataFixed.AdditionalFixedMessage) == 0 {
		return nil, nil, errors.New("no proposal envelope was attached to the instruction")
	}
	// AdditionalFixedMessage carries the PACKAGE the relay client fetched, so
	// the raw bytes are kept and handed to SignBTCBatch: binding happens against
	// the package hash the chain finalized, signature included.
	// Decoded only far enough to fail early and legibly on obvious rubbish. The
	// binding that matters happens inside SignBTCBatch, against the package
	// hash the chain finalized.
	raw := dataFixed.AdditionalFixedMessage
	if _, _, err := btcenvelope.SplitPackage(raw); err != nil {
		return nil, nil, err
	}

	teeID := p.TeeID()
	keyIDs := instr.KeysFor(teeID)
	if len(keyIDs) == 0 {
		return nil, nil, errors.New("no keys for signing")
	}

	chainID, err := p.ChainID()
	if err != nil {
		return nil, nil, err
	}

	// Timeout check before touching key material: an expired context means the
	// quorum has moved on, and signing anyway only produces a signature nobody
	// will collect.
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	p.RLock()
	keys, err := loadBTCKeys(p.Storage, instr.WalletID, keyIDs, dataFixed)
	p.RUnlock()
	if err != nil {
		return nil, nil, err
	}

	batches := make([]*publicwallets.BTCBatch, len(keys))
	for i, w := range keys {
		if batches[i], err = w.CheckBTCBatch(instr, raw, chainID); err != nil {
			return nil, nil, err
		}
	}

	switch submissionTag {
	case types.Threshold:
	case types.End:
		return []byte{}, nil, nil
	default:
		return nil, nil, errors.New("unexpected submission tag")
	}

	resp := BTCSignResponse{Txid: instr.Txid}
	for i, w := range keys {
		sigs, serr := w.SignBTCBatch(ctx, batches[i])
		if serr != nil {
			return nil, nil, serr
		}
		for _, s := range sigs {
			resp.Signatures = append(resp.Signatures, BTCSignatureResponse{
				KeyID: w.KeyID, Index: s.Index, Signature: s.Signature, PubKey: s.PubKey,
			})
		}
	}

	encoded, err := json.Marshal(resp)
	if err != nil {
		return nil, nil, fmt.Errorf("encoding signature set: %w", err)
	}
	return encoded, nil, nil
}

// loadBTCKeys fetches and validates the bitcoin keys for the given keyIDs.
// Must be called with the storage read lock held.
//
// The keys are copies, so signing needs no lock, and a batch, which derives a
// script and signs for every input, does not hold up every other wallet
// operation while it runs.
func loadBTCKeys(storage *walletstorage.Storage, walletID [32]byte, keyIDs []uint64, dataFixed *instruction.DataFixed) ([]*publicwallets.Wallet, error) {
	keys := make([]*publicwallets.Wallet, 0, len(keyIDs))
	for _, keyID := range keyIDs {
		w, err := storage.Get(publicwallets.KeyIDPair{WalletID: walletID, KeyID: keyID})
		if err != nil {
			return nil, fmt.Errorf("loading key %d: %w", keyID, err)
		}
		if w.KeyType != publicwallets.BTCType {
			return nil, errors.New("key type does not allow the action")
		}
		if w.SigningAlgo != publicwallets.BTCSignAlgo {
			return nil, errors.New("key's signing algorithm does not allow the action")
		}
		if err := processorutils.CheckMatchingCosigners(dataFixed.Cosigners, w.Cosigners, dataFixed.CosignersThreshold, w.CosignersThreshold); err != nil {
			return nil, err
		}
		keys = append(keys, w)
	}
	return keys, nil
}
