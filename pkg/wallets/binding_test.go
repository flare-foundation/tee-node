package wallets_test

import (
	"encoding/json"
	"testing"

	"github.com/flare-foundation/fcc-node/pkg/wallets"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The provisioned binding and the one the machine stores must describe the same
// wallet, or a machine signs for addresses nobody agreed on.
func TestProvisionedBindingSurvivesStorage(t *testing.T) {
	ws := fleet(t, 3, 2)
	stored, err := ws[0].BTCBindingOf()
	require.NoError(t, err)

	wire, err := csp.EncodeBinding(csp.Binding{
		WalletID:    [32]byte{0x01},
		Network:     stored.Network,
		Threshold:   uint32(stored.Threshold),
		ParentXpubs: stored.ParentXpubs,
	})
	require.NoError(t, err)

	got, err := csp.DecodeBinding(wire)
	require.NoError(t, err)

	settings, err := json.Marshal(wallets.BTCBinding{
		Network: got.Network, Threshold: int(got.Threshold), ParentXpubs: got.ParentXpubs,
	})
	require.NoError(t, err)

	w := ws[0]
	w.Settings = settings
	reread, err := w.BTCBindingOf()
	require.NoError(t, err)
	assert.Equal(t, stored, reread, "the binding changed on its way through the wire format")
}

// A machine must refuse a binding it is not part of, or a quorum could point it
// at a wallet it holds no key in and use it as a signing oracle.
func TestMachineCanDetectItIsNotASigner(t *testing.T) {
	ws := fleet(t, 3, 2)
	binding, err := ws[0].BTCBindingOf()
	require.NoError(t, err)

	mineProof, mineErr := ws[0].KeyExistenceProof(common0())
	require.NoError(t, mineErr)
	mine := string(mineProof.PublicKey)
	b := csp.Binding{
		WalletID: [32]byte{0x01}, Network: binding.Network,
		Threshold: uint32(binding.Threshold), ParentXpubs: binding.ParentXpubs,
	}
	assert.True(t, b.Contains(mine), "this machine should be among the signers")

	outsider := fleet(t, 1, 1)[0]
	theirsProof, theirsErr := outsider.KeyExistenceProof(common0())
	require.NoError(t, theirsErr)
	theirs := string(theirsProof.PublicKey)
	assert.False(t, b.Contains(theirs), "a machine outside the wallet was reported as a signer")
}
