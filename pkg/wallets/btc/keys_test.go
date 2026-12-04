package btc_test

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-node/pkg/wallets/btc"
	"github.com/flare-foundation/go-flare-common/pkg/btc/account"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// machine is a signer's key: a BIP-32 seed and the chain parameters it is
// derived under.
type machine struct {
	seed   []byte
	params *chaincfg.Params
}

// networks are the chain parameters a Bitcoin key is derived under.
var networks = []*chaincfg.Params{&chaincfg.MainNetParams, &chaincfg.TestNet3Params}

// newMachine returns a machine with a new seed under the parameters.
func newMachine(t *testing.T, params *chaincfg.Params) machine {
	t.Helper()
	seed, err := btc.GenerateSeed()
	require.NoError(t, err)
	return machine{seed: seed, params: params}
}

// testMachine returns a new test network machine.
func testMachine(t *testing.T) machine {
	t.Helper()
	return newMachine(t, &chaincfg.TestNet3Params)
}

// onNetwork returns the machine's seed under other chain parameters.
func onNetwork(m machine, params *chaincfg.Params) machine {
	m.params = params
	return m
}

func TestGenerateProducesABIP32Seed(t *testing.T) {
	seed, err := btc.GenerateSeed()
	require.NoError(t, err)
	_, err = hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	require.NoError(t, err, "generated material is not a usable BIP-32 seed")

	other, err := btc.GenerateSeed()
	require.NoError(t, err)
	assert.NotEqual(t, seed, other, "two generated seeds are identical")
}

// The published key is the 78-byte serialization of the extended public key
// at m/87'/coin', with the coin the chain parameters name: the bytes inside
// its Base58Check text, without the checksum.
func TestPublishedKeyIsTheWalletLevelOfItsNetwork(t *testing.T) {
	for _, c := range []struct {
		params *chaincfg.Params
		coin   uint32
	}{
		{&chaincfg.MainNetParams, 0},
		{&chaincfg.TestNet3Params, 1},
	} {
		m := newMachine(t, c.params)
		published := publishedKeyOf(t, m)

		// Compare with btcd's own derivation and serialization.
		master, err := hdkeychain.NewMaster(m.seed, c.params)
		require.NoError(t, err)
		purpose, err := master.Derive(hdkeychain.HardenedKeyStart + account.Purpose)
		require.NoError(t, err)
		coin, err := purpose.Derive(hdkeychain.HardenedKeyStart + c.coin)
		require.NoError(t, err)
		want, err := coin.Neuter()
		require.NoError(t, err)
		assert.Equal(t, base58.Decode(want.String())[:account.SerializedXpubLen], published,
			"the published key is not m/87'/%d'", c.coin)

		key := parsed(t, published)
		assert.False(t, key.IsPrivate(), "an extended PRIVATE key was published")
		assert.Equal(t, uint8(2), key.Depth(), "the published key is not the wallet level")
		assert.Equal(t, hdkeychain.HardenedKeyStart+c.coin, key.ChildIndex(), "the published key is not under coin %d'", c.coin)
		assert.True(t, key.IsForNet(c.params), "the published key does not carry its coin's version bytes")
	}
}

// One seed under the two networks publishes unrelated keys.
func TestTheNetworkChoosesTheCoin(t *testing.T) {
	m := newMachine(t, &chaincfg.MainNetParams)
	mainnet := parsed(t, publishedKeyOf(t, m))
	test := parsed(t, publishedKeyOf(t, onNetwork(m, &chaincfg.TestNet3Params)))

	mainPub, err := mainnet.ECPubKey()
	require.NoError(t, err)
	testPub, err := test.ECPubKey()
	require.NoError(t, err)
	assert.NotEqual(t, mainPub.SerializeCompressed(), testPub.SerializeCompressed(),
		"the two coins share a key")
}

// Public derivation from the published key reaches the signing keys.
func TestPublishedKeyDerivesTheSigningKeys(t *testing.T) {
	for _, params := range networks {
		m := newMachine(t, params)
		published := parsed(t, publishedKeyOf(t, m))

		var err error
		for _, c := range []struct {
			account uint32
			chain   uint8
			index   uint32
		}{
			{0, 0, 0},
			{0, 1, 0},
			{3, 1, 7},
			{2, 0, 9},
		} {
			k := published
			for _, step := range []uint32{c.account, uint32(c.chain), c.index} {
				k, err = k.Derive(step)
				require.NoError(t, err)
			}
			want, err := k.ECPubKey()
			require.NoError(t, err)

			got, err := btc.InputPubKey(m.seed, m.params, c.account, c.chain, c.index)
			require.NoError(t, err)
			assert.Equal(t, want.SerializeCompressed(), got,
				"account %d chain %d index %d: the signing key is not the one the published key derives",
				c.account, c.chain, c.index)
		}
	}
}

// PrivateKey is the key at m/87'/coin', whose public key ParsePubKey returns
// from the published key.
func TestPrivateKeyIsThePublishedKey(t *testing.T) {
	for _, params := range networks {
		m := newMachine(t, params)
		want, err := parsed(t, publishedKeyOf(t, m)).ECPubKey()
		require.NoError(t, err)

		sk, err := btc.PrivateKey(m.seed, m.params)
		require.NoError(t, err)
		require.Len(t, sk, 32)
		_, pub := btcec.PrivKeyFromBytes(sk)
		assert.Equal(t, want.SerializeCompressed(), pub.SerializeCompressed(), "%s", params.Name)

		got, err := btc.ParsePubKey(publishedKeyOf(t, m))
		require.NoError(t, err)
		assert.Equal(t, want.SerializeCompressed(), crypto.CompressPubkey(got), "%s", params.Name)
	}
}

// ParsePubKey accepts only a published key in its serialized form.
func TestParsePubKeyRejectsAnotherForm(t *testing.T) {
	m := testMachine(t)
	leaf, err := btc.InputPubKey(m.seed, m.params, 0, 0, 0)
	require.NoError(t, err)
	_, err = btc.ParsePubKey(leaf)
	assert.ErrorContains(t, err, "78-byte", "parsed a bare point")

	key := parsed(t, publishedKeyOf(t, m))
	_, err = btc.ParsePubKey([]byte(key.String()))
	assert.ErrorContains(t, err, "78-byte", "parsed the Base58Check text")

	deeper, err := key.Derive(0)
	require.NoError(t, err)
	_, err = btc.ParsePubKey(serialized(t, deeper))
	assert.ErrorContains(t, err, "at depth 3, want 2 (m/87'/coin')")
}

func TestCheckPublishedKey(t *testing.T) {
	for _, params := range networks {
		published := publishedKeyOf(t, newMachine(t, params))
		require.NoError(t, btc.CheckPubKey(published))

		key := parsed(t, published)
		assert.ErrorContains(t, btc.CheckPubKey([]byte(key.String())), "78-byte", "the Base58Check text was accepted")

		deeper, err := key.Derive(0)
		require.NoError(t, err)
		assert.ErrorContains(t, btc.CheckPubKey(serialized(t, deeper)), "at depth 3, want 2 (m/87'/coin')")
	}

	ecdsaKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	assert.Error(t, btc.CheckPubKey(crypto.FromECDSAPub(&ecdsaKey.PublicKey)[1:]), "a bare point was accepted")

	// The version bytes must match the coin.
	mainnet := parsed(t, publishedKeyOf(t, newMachine(t, &chaincfg.MainNetParams)))
	asTpub, err := mainnet.CloneWithVersion(chaincfg.TestNet3Params.HDPublicKeyID[:])
	require.NoError(t, err)
	assert.ErrorContains(t, btc.CheckPubKey(serialized(t, asTpub)), "version bytes do not match coin type 0")
}

func TestDerivationIsDeterministicAndPathSensitive(t *testing.T) {
	m := testMachine(t)

	a, err := btc.InputPubKey(m.seed, m.params, 0, 0, 0)
	require.NoError(t, err)
	again, err := btc.InputPubKey(m.seed, m.params, 0, 0, 0)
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
		other, err := btc.InputPubKey(m.seed, m.params, c.account, c.chain, c.index)
		require.NoError(t, err, c.name)
		assert.NotEqual(t, a, other, "%s produced the same key", c.name)
	}

	mainnet, err := btc.InputPubKey(m.seed, &chaincfg.MainNetParams, 0, 0, 0)
	require.NoError(t, err)
	assert.NotEqual(t, a, mainnet, "the two networks derived the same leaf")
}

func TestDerivationRejectsOutOfRangeCoordinates(t *testing.T) {
	m := testMachine(t)

	_, err := btc.InputPubKey(m.seed, m.params, hdkeychain.HardenedKeyStart, 0, 0)
	assert.Error(t, err, "a hardened account index was accepted")

	_, err = btc.InputPubKey(m.seed, m.params, 0, 0, hdkeychain.HardenedKeyStart)
	assert.Error(t, err, "a hardened address index was accepted")

	_, err = btc.InputPubKey(m.seed, m.params, 0, 2, 0)
	assert.Error(t, err, "chain 2 was accepted; only 0 and 1 exist")
}

func TestSignInputProducesAVerifiableSignature(t *testing.T) {
	m := testMachine(t)
	sighash := make([]byte, 32)
	for i := range sighash {
		sighash[i] = byte(i)
	}

	sig, err := btc.SignInput(m.seed, m.params, 0, 0, 0, sighash)
	require.NoError(t, err)
	require.NotEmpty(t, sig)

	pub, err := btc.InputPubKey(m.seed, m.params, 0, 0, 0)
	require.NoError(t, err)
	require.NoError(t, verifyDER(sig, sighash, pub), "signature does not verify under the derived key")

	otherPub, err := btc.InputPubKey(m.seed, m.params, 0, 0, 1)
	require.NoError(t, err)
	assert.Error(t, verifyDER(sig, sighash, otherPub), "signature verified under the key of another address")
}

// Input signatures match btcec's RFC 6979 signatures byte for byte.
func TestSignInputIsDeterministicRFC6979(t *testing.T) {
	m := testMachine(t)
	for i := range 64 {
		sighash := make([]byte, 32)
		_, err := rand.Read(sighash)
		require.NoError(t, err)
		index := uint32(i)

		sig, err := btc.SignInput(m.seed, m.params, 0, 0, index, sighash)
		require.NoError(t, err)
		again, err := btc.SignInput(m.seed, m.params, 0, 0, index, sighash)
		require.NoError(t, err)
		require.Equal(t, sig, again, "signing the same sighash twice gave two signatures")

		priv := hdLeaf(t, m, 0, 0, index)
		want := btcecdsa.Sign(priv, sighash).Serialize()
		require.Equal(t, want, sig, "the signature is not btcec's RFC 6979 signature")

		parsedSig, err := btcecdsa.ParseDERSignature(sig)
		require.NoError(t, err, "not strict DER")
		s := parsedSig.S()
		require.False(t, s.IsOverHalfOrder(), "a high-S signature")
		require.True(t, parsedSig.Verify(sighash, priv.PubKey()))
	}
}

func TestSignInputRejectsAMalformedSighash(t *testing.T) {
	m := testMachine(t)
	_, err := btc.SignInput(m.seed, m.params, 0, 0, 0, []byte{0x01})
	assert.Error(t, err, "a 1-byte sighash was accepted")
}

// hdLeaf derives the private key at m/87'/coin'/account/chain/index with
// btcd's hdkeychain, as an independent reference.
func hdLeaf(t *testing.T, m machine, accountIndex uint32, chain uint8, index uint32) *btcec.PrivateKey {
	t.Helper()
	k, err := hdkeychain.NewMaster(m.seed, m.params)
	require.NoError(t, err)
	coin := uint32(1)
	if m.params.Name == chaincfg.MainNetParams.Name {
		coin = 0
	}
	for _, i := range []uint32{hdkeychain.HardenedKeyStart + account.Purpose, hdkeychain.HardenedKeyStart + coin, accountIndex, uint32(chain), index} {
		k, err = k.Derive(i)
		require.NoError(t, err)
	}
	priv, err := k.ECPrivKey()
	require.NoError(t, err)
	return priv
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

// publishedKeyOf returns the machine's published key.
func publishedKeyOf(t *testing.T, m machine) []byte {
	t.Helper()
	k, err := btc.PubKey(m.seed, m.params)
	require.NoError(t, err)
	return k
}

// parsed parses a published key.
func parsed(t *testing.T, b []byte) *hdkeychain.ExtendedKey {
	t.Helper()
	k, err := account.ParseSerializedXpub(b)
	require.NoError(t, err, "the published key does not parse as a serialized BIP-32 extended public key")
	return k
}

// serialized is the 78-byte serialization of an extended public key.
func serialized(t *testing.T, k *hdkeychain.ExtendedKey) []byte {
	t.Helper()
	b, err := account.SerializeXpub(k)
	require.NoError(t, err)
	return b
}
