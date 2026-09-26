package signutils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/flare-foundation/fcc-node/internal/node"
	"github.com/flare-foundation/fcc-node/internal/router/queue"
	"github.com/flare-foundation/fcc-node/internal/settings"
	"github.com/flare-foundation/fcc-node/internal/wallets"
	"github.com/flare-foundation/fcc-node/pkg/types"
	publicwallets "github.com/flare-foundation/fcc-node/pkg/wallets"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/logger"
	"github.com/flare-foundation/go-flare-common/pkg/policy"
	csigning "github.com/flare-foundation/go-flare-common/pkg/signing"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/xrpl"
)

type Processor struct {
	*wallets.Storage
	node.IdentifierAndSigner
	proxyURL       *settings.ProxyURLMutex
	activeRoutines atomic.Int64
}

// NewProcessor creates a signing instruction processor backed by the provided
// wallet storage and FCC node.
func NewProcessor(iAndS node.IdentifierAndSigner, wStorage *wallets.Storage, proxyURL *settings.ProxyURLMutex) Processor {
	return Processor{
		Storage:             wStorage,
		IdentifierAndSigner: iAndS,
		proxyURL:            proxyURL,
	}
}

// SignXRPLPayment signs the XRP Ledger payment described in the instruction for
// each fee schedule entry upfront, then spawns a goroutine that posts the
// cumulative signed transaction set to the proxy after each entry's scheduled
// delay elapses.
func (p *Processor) SignXRPLPayment(
	ctx context.Context,
	submissionTag types.SubmissionTag,
	dataFixed *instruction.DataFixed,
	_ []hexutil.Bytes,
	_ []common.Address,
	_ *policy.SigningPolicy,
) ([]byte, []byte, error) {
	inst, err := types.ParseXRPLPaymentInstruction(dataFixed)
	if err != nil {
		return nil, nil, err
	}

	entries, err := xrpl.ParseFeeEntries(inst.FeeSchedule)
	if err != nil {
		return nil, nil, err
	}
	if len(entries) == 0 {
		return nil, nil, errors.New("fee schedule is empty")
	}
	if len(entries) > settings.MaxFeeEntries {
		return nil, nil, fmt.Errorf("fee schedule has %d entries, maximum is %d", len(entries), settings.MaxFeeEntries)
	}
	for i, entry := range entries {
		if entry.Delay > settings.MaxFeeScheduleTime {
			return nil, nil, fmt.Errorf("fee entry %d delay %v exceeds maximum %v", i, entry.Delay, settings.MaxFeeScheduleTime)
		}
	}

	teeID := p.TeeID()
	keyIDs := make([]uint64, 0, len(inst.TeeIdKeyIdPairs))
	for _, pair := range inst.TeeIdKeyIdPairs {
		if pair.TeeId == teeID {
			keyIDs = append(keyIDs, pair.KeyId)
		}
	}
	if len(keyIDs) == 0 {
		return nil, nil, errors.New("no keys for signing")
	}

	p.RLock()
	keys, err := loadKeys(p.Storage, inst.WalletId, keyIDs, dataFixed, []common.Hash{publicwallets.XRPType}, publicwallets.XRPSignAlgo)
	p.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	privateKeys, err := xrplPrivateKeys(keys)
	if err != nil {
		return nil, nil, err
	}

	signedTxs := make(types.XRPSignResponse, len(entries))
	for i := range entries {
		signedTxs[i], err = buildSignedXRPLTx(inst, privateKeys, i)
		if err != nil {
			return nil, nil, err
		}
	}

	switch submissionTag {
	case types.Threshold:
		if p.proxyURL == nil {
			return nil, nil, errors.New("proxy URL not configured")
		}
		p.proxyURL.RLock()
		proxyURL := p.proxyURL.URL
		p.proxyURL.RUnlock()
		if proxyURL == "" {
			return nil, nil, errors.New("proxy URL not set")
		}

		chainID, err := p.ChainID()
		if err != nil {
			return nil, nil, err
		}

		// Reserve a slot atomically: a separate Load-then-Add would let two
		// concurrent callers both observe a count below the cap and both proceed.
		if n := p.activeRoutines.Add(1); n > int64(settings.MaxSignGoroutines) {
			p.activeRoutines.Add(-1)
			return nil, nil, errors.New("maximum number of concurrent sign goroutines reached")
		}

		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					logger.Errorf("sign schedule goroutine panic: %v", rec)
				}
				p.activeRoutines.Add(-1)
			}()
			startTime := time.Now()
			for i, entry := range entries {
				time.Sleep(time.Until(startTime.Add(entry.Delay)))

				responseData, err := json.Marshal(signedTxs[:i+1])
				if err != nil { // this should never happen since the data is well-formed, but we handle it just in case
					logger.Errorf("sign schedule: try %d error marshaling response: %v", i, err)
					return
				}

				var status uint8
				if i < len(entries)-1 {
					status = 3 + uint8(i) // status 3 for the first response, 4 for the second, etc.
				} else {
					status = 1 // final response after all entries
				}
				result := types.ActionResult{
					ID:            dataFixed.InstructionID,
					SubmissionTag: submissionTag,
					Status:        status,
					Version:       settings.EncodingVersion,
					OPType:        dataFixed.OPType,
					OPCommand:     dataFixed.OPCommand,
					Data:          responseData,
				}

				signHash, err := csigning.NewPayload(csigning.TEEActionResult, chainID, common.BytesToHash(result.Hash())).Hash()
				if err != nil {
					logger.Errorf("sign schedule: try %d computing sign hash error: %v", i, err)
					return
				}
				sig, err := p.Sign(signHash[:])
				if err != nil { // this should never happen since we already signed the same data during pre-processing, but we handle it just in case
					logger.Errorf("sign schedule: try %d signing result error: %v", i, err)
					return
				}

				response := &types.ActionResponse{
					Result:    result,
					Signature: sig,
				}

				if err := queue.PostActionResponse(proxyURL+"/result", response); err != nil {
					logger.Errorf("sign schedule: try %d error posting result: %v", i, err)
					continue
				}
			}
		}()

	case types.End:
	default:
		return nil, nil, errors.New("unexpected submission tag")
	}

	return []byte{}, nil, nil
}

// SignBTCPayment signs a settled CSP batch.
//
// Two payloads arrive together and neither is sufficient alone. OriginalMessage
// is what the CHAIN decided — account, sequence position, attempt, anchor,
// nonce, proposal hash — and it is small and finalized. AdditionalFixedMessage
// is the envelope the data providers fetched from the DAL, carrying the
// transaction itself, and it is large and untrusted. The proposal hash is what
// joins them, and CheckBTCBatch refuses to proceed unless it does.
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
	// AdditionalFixedMessage carries the PACKAGE the relay client fetched. It is
	// only split here, to fail early and legibly on obvious rubbish; the binding
	// that matters happens in CheckBTCBatch, against the package hash the chain
	// finalized, signature included.
	raw := dataFixed.AdditionalFixedMessage
	if _, _, err := csp.SplitPackage(raw); err != nil {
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
	keys, err := loadKeys(p.Storage, instr.WalletID, keyIDs, dataFixed, publicwallets.BTCKeyTypes, publicwallets.BTCSignAlgo)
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

	// The txid is the envelope's: the instruction is chain-neutral, committing
	// to Bitcoin's facts by hash and naming none of them, and the envelope is
	// the thing being signed. Every batch was bound to the same package, so any
	// one of them names it.
	resp := types.BTCSignResponse{Txid: batches[0].Txid()}
	for i, w := range keys {
		sigs, serr := w.SignBTCBatch(ctx, batches[i])
		if serr != nil {
			return nil, nil, serr
		}
		for _, s := range sigs {
			resp.Signatures = append(resp.Signatures, types.BTCSignatureResponse{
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
