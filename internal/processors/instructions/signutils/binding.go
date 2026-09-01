package signutils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	publicwallets "github.com/flare-foundation/fcc-node/pkg/wallets"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/policy"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"

	"github.com/flare-foundation/fcc-node/pkg/types"
)

// ProvisionBTCBinding stores the wallet's multisig configuration.
//
// This is the step that turns n independently generated keys into one wallet.
// It cannot happen during key generation: each machine generates alone, so the
// complete xpub set exists only after every key has been confirmed on chain.
//
// The machine verifies it BELONGS to the binding before storing it — its own
// published xpub must appear among the signers. Without that check a quorum
// could provision a machine with an arbitrary xpub set and then have it derive,
// and sign for, addresses of a wallet it has no key in.
func (p *Processor) ProvisionBTCBinding(
	ctx context.Context,
	_ types.SubmissionTag,
	dataFixed *instruction.DataFixed,
	_ []hexutil.Bytes,
	_ []common.Address,
	_ *policy.SigningPolicy,
) ([]byte, []byte, error) {
	binding, err := csp.DecodeBinding(dataFixed.OriginalMessage)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	p.Lock()
	defer p.Unlock()

	wallets := p.GetWallets()
	stored := 0
	for _, w := range wallets {
		if w.WalletID != binding.WalletID || w.SigningAlgo != publicwallets.BTCSignAlgo {
			continue
		}
		// The machine's own published key must be one of the signers.
		//
		// main made this fallible — a proof is no longer produced with an unset
		// key — and the error must be RETURNED, not absorbed. A wallet whose key
		// will not derive would otherwise contribute an empty string here, fail
		// Contains, and be reported as "not among the signers": a true sentence
		// about the wrong problem, which sends the reader to the binding when
		// the fault is the key.
		proof, perr := w.KeyExistenceProof(p.TeeID())
		if perr != nil {
			return nil, nil, fmt.Errorf("cannot build this machine's key existence proof: %w", perr)
		}
		mine := string(proof.PublicKey)
		if !binding.Contains(mine) {
			return nil, nil, errors.New("this machine's key is not among the binding's signers")
		}
		settings, merr := json.Marshal(publicwallets.BTCBinding{
			Network:     binding.Network,
			Threshold:   int(binding.Threshold),
			ParentXpubs: binding.ParentXpubs,
		})
		if merr != nil {
			return nil, nil, fmt.Errorf("encoding binding for storage: %w", merr)
		}
		idPair := publicwallets.KeyIDPair{WalletID: w.WalletID, KeyID: w.KeyID}
		if serr := p.UpdateSettings(idPair, settings); serr != nil {
			return nil, nil, fmt.Errorf("storing binding: %w", serr)
		}
		stored++
	}
	if stored == 0 {
		return nil, nil, errors.New("no bitcoin key for this wallet on this machine")
	}

	result, err := json.Marshal(map[string]any{
		"walletId":  common.Hash(binding.WalletID),
		"threshold": binding.Threshold,
		"signers":   len(binding.ParentXpubs),
		"network":   binding.Network,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("encoding result: %w", err)
	}
	return result, nil, nil
}
