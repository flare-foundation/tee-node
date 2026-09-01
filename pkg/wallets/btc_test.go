package wallets_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/ethereum/go-ethereum/common"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/flare-foundation/fcc-node/pkg/wallets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func btcWallet(t *testing.T, network string) *wallets.Wallet {
	t.Helper()
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	return &wallets.Wallet{
		SigningAlgo: wallets.BTCSignAlgo,
		KeyType:     wallets.BTCType,
		PrivateKey:  seed,
		Settings:    hexutil.Bytes(network),
		Status:      &wallets.WalletStatus{},
	}
}

func TestGenerateProducesABIP32Seed(t *testing.T) {
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	// A scalar would be exactly 32 bytes too, so length alone proves little —
	// what matters is that BIP-32 accepts it as seed material.
	_, err = hdkeychain.NewMaster(seed, &chaincfg.RegressionNetParams)
	require.NoError(t, err, "generated material is not a usable BIP-32 seed")

	other, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	assert.NotEqual(t, seed, other, "two generated seeds are identical")
}

// The published material must be an EXTENDED public key. A bare point cannot
// derive anything, so the n-of-m address could not be built from it.
func TestPublishedKeyIsAnExtendedPublicKey(t *testing.T) {
	w := btcWallet(t, "regtest")
	proof, proofErr := w.KeyExistenceProof(common0())
	require.NoError(t, proofErr)
	xpub := string(proof.PublicKey)

	key, err := hdkeychain.NewKeyFromString(xpub)
	require.NoError(t, err, "published key does not parse as an extended key")
	assert.False(t, key.IsPrivate(), "an extended PRIVATE key was published")

	// It must be usable for public derivation, which is the whole point.
	_, err = key.Derive(0)
	require.NoError(t, err)
}

// The network is part of the key's identity: the same seed publishes different
// extended keys, and therefore different addresses, on different networks.
func TestNetworkChangesThePublishedKey(t *testing.T) {
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)

	mk := func(network string) string {
		w := &wallets.Wallet{
			SigningAlgo: wallets.BTCSignAlgo,
			PrivateKey:  seed,
			Settings:    hexutil.Bytes(network),
			Status:      &wallets.WalletStatus{},
		}
		p, err := w.KeyExistenceProof(common0())
		require.NoError(t, err)

		return string(p.PublicKey)
	}
	assert.NotEqual(t, mk("regtest"), mk("mainnet"), "one seed published the same key on two networks")
}

func TestDerivationIsDeterministicAndPathSensitive(t *testing.T) {
	w := btcWallet(t, "regtest")

	a, err := w.BTCPubKey(0, 0, 0)
	require.NoError(t, err)
	again, err := w.BTCPubKey(0, 0, 0)
	require.NoError(t, err)
	assert.Equal(t, a, again, "derivation is not deterministic")

	for _, c := range []struct {
		name    string
		account uint32
		chain   uint8
		index   uint32
	}{
		{"different account", 1, 0, 0},
		{"different chain", 0, 1, 0},
		{"different index", 0, 0, 1},
	} {
		other, err := w.BTCPubKey(c.account, c.chain, c.index)
		require.NoError(t, err, c.name)
		assert.NotEqual(t, a, other, "%s produced the same key", c.name)
	}
}

// The path arrives inside a proposal, so it is untrusted. Steering derivation
// into the hardened range would silently change what the path means.
func TestDerivationRejectsOutOfRangeCoordinates(t *testing.T) {
	w := btcWallet(t, "regtest")

	_, err := w.BTCPubKey(hdkeychain.HardenedKeyStart, 0, 0)
	assert.Error(t, err, "a hardened account index was accepted")

	_, err = w.BTCPubKey(0, 0, hdkeychain.HardenedKeyStart)
	assert.Error(t, err, "a hardened address index was accepted")

	_, err = w.BTCPubKey(0, 2, 0)
	assert.Error(t, err, "chain 2 was accepted; only 0 and 1 exist")
}

func TestSignBTCInputProducesAVerifiableSignature(t *testing.T) {
	w := btcWallet(t, "regtest")
	sighash := make([]byte, 32)
	for i := range sighash {
		sighash[i] = byte(i)
	}

	sig, err := w.SignBTCInput(0, 0, 0, sighash)
	require.NoError(t, err)
	require.NotEmpty(t, sig)

	pub, err := w.BTCPubKey(0, 0, 0)
	require.NoError(t, err)
	require.NoError(t, verifyDER(sig, sighash, pub), "signature does not verify under the derived key")

	// A signature from one path must not verify under another.
	otherPub, err := w.BTCPubKey(0, 1, 0)
	require.NoError(t, err)
	assert.Error(t, verifyDER(sig, sighash, otherPub), "signature verified under the wrong derived key")
}

// A sighash is already a double SHA-256; anything else is a caller error.
func TestSignBTCInputRejectsAMalformedSighash(t *testing.T) {
	w := btcWallet(t, "regtest")
	_, err := w.SignBTCInput(0, 0, 0, []byte{0x01})
	assert.Error(t, err, "a 1-byte sighash was accepted")
}

func TestNonBTCWalletRefusesBTCOperations(t *testing.T) {
	w := &wallets.Wallet{SigningAlgo: wallets.XRPSignAlgo, PrivateKey: make([]byte, 32)}
	_, err := w.SignBTCInput(0, 0, 0, make([]byte, 32))
	assert.Error(t, err)
	_, err = w.BTCPubKey(0, 0, 0)
	assert.Error(t, err)
}

func TestBTCIsAnAcceptedAlgorithm(t *testing.T) {
	assert.Contains(t, wallets.Algos, wallets.BTCSignAlgo,
		"BTC is not in Algos, so walletutils would reject every bitcoin wallet")
}

// verifyDER checks a DER-encoded ECDSA signature against a compressed pubkey.
func verifyDER(sig, msg, pubKey []byte) error {
	pub, err := btcec.ParsePubKey(pubKey)
	if err != nil {
		return err
	}
	parsed, err := btcecdsa.ParseDERSignature(sig)
	if err != nil {
		return err
	}
	if !parsed.Verify(msg, pub) {
		return errors.New("signature does not verify")
	}
	return nil
}

// xpubOf is the published extended key, or a failed test. main made
// KeyExistenceProof fallible; these call sites only ever want the key.
func xpubOf(t *testing.T, w *wallets.Wallet) string {
	t.Helper()
	p, err := w.KeyExistenceProof(common.Address{})
	require.NoError(t, err)

	return string(p.PublicKey)
}

// common0 is the zero TEE id; KeyExistenceProof only echoes it back.
func common0() common.Address { return common.Address{} }

// The network is part of a key's identity, not a formatting detail: the same
// seed publishes a different extended key on mainnet and testnet, and an
// address derived under the wrong parameters is simply a different address.
//
// This is the property behind a real defect — keys published in the mainnet
// form because nothing seeded the network before the xpub was published, after
// which every derivation against another network failed on the version byte.
func TestPublishedKeyIsNetworkSpecific(t *testing.T) {
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)

	sameSeed := func(network string) *wallets.Wallet {
		return &wallets.Wallet{
			SigningAlgo: wallets.BTCSignAlgo,
			KeyType:     wallets.BTCType,
			PrivateKey:  seed,
			Settings:    hexutil.Bytes(network),
			Status:      &wallets.WalletStatus{},
		}
	}

	// One seed, two networks: the form differs and so does the key.
	main := xpubOf(t, sameSeed("mainnet"))
	regSame := xpubOf(t, sameSeed("regtest"))

	require.True(t, strings.HasPrefix(main, "xpub"), "mainnet publishes an xpub, got %.4s", main)
	require.True(t, strings.HasPrefix(regSame, "tpub"), "test networks publish a tpub, got %.4s", regSame)
	require.NotEqual(t, main, regSame, "one seed must not publish the same key on two networks")

	// And the form follows the network for an independently generated key too,
	// so this is a property of the network rather than of this seed.
	require.True(t, strings.HasPrefix(
		xpubOf(t, btcWallet(t, "mainnet")), "xpub"))
	require.True(t, strings.HasPrefix(
		xpubOf(t, btcWallet(t, "signet")), "tpub"))
}
