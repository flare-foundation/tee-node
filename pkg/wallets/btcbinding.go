package wallets

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chaincfg"
)

// BTCBinding is what a machine must know about its wallet before it can sign a
// Bitcoin transaction: the network, the k-of-n threshold, and the OTHER
// participants' published wallet-level xpubs.
//
// It is PROVISIONED, never taken from the signing package. A machine signs an
// input by deriving the k-of-n witness script the input's scriptPubKey commits
// to; if the xpub set came from the package, whoever assembled the package
// could substitute their own keys and have the machine sign a transaction
// spending to a wallet it does not own. Deriving from provisioned material is
// what makes wallet ownership provable rather than asserted.
//
// The binding necessarily arrives AFTER key generation: each machine generates
// its own key independently, and the full xpub set only exists once every key
// has been confirmed on chain. That ordering is why it lives in wallet settings
// rather than in the key-generation request.
type BTCBinding struct {
	// Network selects the chain parameters. Part of the key's identity: the
	// same seed yields different addresses on regtest and mainnet.
	Network string `json:"network"`
	// Threshold is k in k-of-n.
	Threshold int `json:"threshold"`
	// ParentXpubs are the n published wallet-level keys at m/87'/coin', in the
	// order they were confirmed. Order does not affect the derived address —
	// BIP-67 sorts the leaf pubkeys — but it is preserved so a machine can find
	// its own entry.
	ParentXpubs []string `json:"parentXpubs"`
}

// Params resolves the chain parameters for this binding.
func (b BTCBinding) Params() (*chaincfg.Params, error) {
	return BTCNetParams(b.Network)
}

// Validate rejects a binding that cannot produce a signable address.
func (b BTCBinding) Validate() error {
	if len(b.ParentXpubs) == 0 {
		return errors.New("binding has no xpubs")
	}
	if b.Threshold < 1 || b.Threshold > len(b.ParentXpubs) {
		return fmt.Errorf("threshold %d is out of range for n=%d", b.Threshold, len(b.ParentXpubs))
	}
	if _, err := b.Params(); err != nil {
		return err
	}
	return nil
}

// BTCBindingOf reads the provisioned binding out of a wallet's settings.
func (w *Wallet) BTCBindingOf() (BTCBinding, error) {
	if w.SigningAlgo != BTCSignAlgo {
		return BTCBinding{}, errors.New("wallet is not a bitcoin wallet")
	}
	if len(w.Settings) == 0 {
		return BTCBinding{}, errors.New("wallet has no bitcoin binding provisioned")
	}
	var b BTCBinding
	if err := json.Unmarshal(w.Settings, &b); err != nil {
		return BTCBinding{}, fmt.Errorf("parsing bitcoin binding: %w", err)
	}
	if err := b.Validate(); err != nil {
		return BTCBinding{}, err
	}
	return b, nil
}
