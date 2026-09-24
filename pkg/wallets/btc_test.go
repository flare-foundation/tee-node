package wallets_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-node/pkg/types"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	"github.com/flare-foundation/fcc-node/pkg/wallets"
	"github.com/flare-foundation/go-flare-common/pkg/tee/structs/wallet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func btcWallet(t *testing.T) *wallets.Wallet {
	t.Helper()
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	return &wallets.Wallet{
		SigningAlgo: wallets.BTCSignAlgo,
		KeyType:     wallets.BTCType,
		PrivateKey:  seed,
		Status:      &wallets.WalletStatus{},
	}
}

func TestGenerateProducesABIP32Seed(t *testing.T) {
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	// A scalar would be exactly 32 bytes too, so length alone proves little —
	// what matters is that BIP-32 accepts it as seed material.
	_, err = hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	require.NoError(t, err, "generated material is not a usable BIP-32 seed")

	other, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	assert.NotEqual(t, seed, other, "two generated seeds are identical")
}

// The published material must be the EXTENDED public key at m/87', in BIP-32's
// standard binary serialization. A bare point cannot derive anything, and a key
// at any other level would derive different addresses than the other key
// holders expect.
func TestPublishedKeyIsTheExtendedPublicKeyAtThePurposeLevel(t *testing.T) {
	w := btcWallet(t)
	published := publishedKeyOf(t, w)
	require.Len(t, published, 78, "the published key is not a 78-byte BIP-32 serialization")

	// btcd derives the same key independently, and its standard serialization
	// must be byte for byte what the machine publishes.
	master, err := hdkeychain.NewMaster(w.PrivateKey, &chaincfg.MainNetParams)
	require.NoError(t, err)
	purpose, err := master.Derive(hdkeychain.HardenedKeyStart + wallets.BTCPurpose)
	require.NoError(t, err)
	want, err := purpose.Neuter()
	require.NoError(t, err)
	assert.Equal(t, serialized(t, want), published, "the published key is not the standard serialization of m/87'")

	key := parsed(t, published)
	assert.False(t, key.IsPrivate(), "an extended PRIVATE key was published")
	assert.Equal(t, uint8(1), key.Depth(), "the published key is not one level below the master")
	assert.Equal(t, uint32(hdkeychain.HardenedKeyStart+wallets.BTCPurpose), key.ChildIndex(), "the published key is not m/87'")
	assert.True(t, key.IsForNet(&chaincfg.MainNetParams), "the published key is not in the xpub serialization")
}

// Public derivation from the published key must reach exactly the keys the
// machine signs with, at every coin type. This is what lets the verifier and
// the proposer derive the wallet's addresses from published keys alone.
func TestPublishedKeyDerivesTheSigningKeys(t *testing.T) {
	w := btcWallet(t)
	published := parsed(t, publishedKeyOf(t, w))

	var err error
	for _, c := range []struct {
		coin, account uint32
		chain         uint8
		index         uint32
	}{
		{0, 0, 0, 0},
		{1, 0, 0, 0},
		{0, 3, 1, 7},
		{1, 2, 0, 9},
	} {
		k := published
		for _, step := range []uint32{c.coin, c.account, uint32(c.chain), c.index} {
			k, err = k.Derive(step)
			require.NoError(t, err)
		}
		want, err := k.ECPubKey()
		require.NoError(t, err)

		got, err := w.BTCPubKey(c.coin, c.account, c.chain, c.index)
		require.NoError(t, err)
		assert.Equal(t, want.SerializeCompressed(), got,
			"coin %d account %d chain %d index %d: the signing key is not the one the published key derives",
			c.coin, c.account, c.chain, c.index)
	}
}

// A new key carries no settings. confirmKey requires an empty settingsVersion
// and settings, and the TEE signs them into the existence proof, so a key
// generated with anything there could never be confirmed.
func TestNewKeyHasNoSettings(t *testing.T) {
	w, err := wallets.GenerateNewKey(wallet.IWalletKeyManagerKeyGenerate{
		KeyType:     wallets.BTCType,
		SigningAlgo: wallets.BTCSignAlgo,
	})
	require.NoError(t, err)

	proof, err := w.KeyExistenceProof(common0())
	require.NoError(t, err)
	assert.Empty(t, proof.Settings, "a new bitcoin key carries settings")
	assert.Equal(t, common.Hash{}, common.Hash(proof.SettingsVersion), "a new bitcoin key carries a settings version")
}

// A wallet signs its own protocol messages, such as its backups, with the key
// at m/87', and anyone holding the published key can verify them.
func TestSignVerifiesUnderThePublishedKey(t *testing.T) {
	w := btcWallet(t)
	msg := []byte("backup split")

	sig, err := w.Sign(msg)
	require.NoError(t, err)
	require.Len(t, sig, 65, "not the recoverable [R || S || V] form the other algorithms use")
	require.NoError(t, wallets.VerifySignature(msg, sig, publishedKeyOf(t, w), wallets.BTCSignAlgo))

	// Independently of the verifier: the signature is over the double SHA-256
	// of the message, by the key the published extended key holds.
	recovered, err := crypto.SigToPub(chainhash.DoubleHashB(msg), sig)
	require.NoError(t, err)
	want, err := parsed(t, publishedKeyOf(t, w)).ECPubKey()
	require.NoError(t, err)
	assert.Equal(t, want.SerializeCompressed(), crypto.CompressPubkey(recovered),
		"the signature is not by the key at m/87' over sha256d(msg)")
}

func TestVerifySignatureRejectsTheWrongKeyMessageOrForm(t *testing.T) {
	w := btcWallet(t)
	msg := []byte("backup split")
	sig, err := w.Sign(msg)
	require.NoError(t, err)
	published := publishedKeyOf(t, w)

	err = wallets.VerifySignature(msg, sig, publishedKeyOf(t, btcWallet(t)), wallets.BTCSignAlgo)
	assert.ErrorContains(t, err, "signer mismatch", "verified under another wallet's key")

	err = wallets.VerifySignature([]byte("another message"), sig, published, wallets.BTCSignAlgo)
	assert.ErrorContains(t, err, "signer mismatch", "verified a signature over another message")

	// The same signature in its high-S form recovers the same key, and must
	// still be refused: equivalent votes would otherwise differ byte for byte.
	highS := bytes.Clone(sig)
	s := new(big.Int).SetBytes(highS[32:64])
	new(big.Int).Sub(crypto.S256().Params().N, s).FillBytes(highS[32:64])
	highS[64] ^= 1
	err = wallets.VerifySignature(msg, highS, published, wallets.BTCSignAlgo)
	assert.ErrorContains(t, err, "non-canonical", "verified a high-S signature")

	// Only a published key will do: not a bare point, and not a key at
	// another level of the tree.
	leaf, err := w.BTCPubKey(0, 0, 0, 0)
	require.NoError(t, err)
	assert.ErrorContains(t, wallets.VerifySignature(msg, sig, leaf, wallets.BTCSignAlgo), "want 78", "verified under a bare point")

	deeper, err := parsed(t, published).Derive(0)
	require.NoError(t, err)
	err = wallets.VerifySignature(msg, sig, serialized(t, deeper), wallets.BTCSignAlgo)
	assert.ErrorContains(t, err, "not published at m/87'")
}

// A backup names the wallet's public key, and only the form the wallet's
// algorithm publishes is accepted: 64 bytes on the curve for the ECDSA
// algorithms, the extended key at m/87' for Bitcoin.
func TestCheckPublicKeyFollowsTheAlgorithm(t *testing.T) {
	ecdsaKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	point := types.PubKeyToBytes(&ecdsaKey.PublicKey)
	require.NoError(t, wallets.CheckPublicKey(point, wallets.EVMSignAlgo))

	offCurve := bytes.Clone(point)
	offCurve[0] ^= 0xff
	assert.Error(t, wallets.CheckPublicKey(offCurve, wallets.EVMSignAlgo), "a point off the curve was accepted")

	w := btcWallet(t)
	published := publishedKeyOf(t, w)
	require.NoError(t, wallets.CheckPublicKey(published, wallets.BTCSignAlgo))
	assert.Error(t, wallets.CheckPublicKey(point, wallets.BTCSignAlgo), "a bare point was accepted as a bitcoin key")
	assert.Error(t, wallets.CheckPublicKey(published, wallets.EVMSignAlgo), "a bitcoin key was accepted as an EVM key")

	deeper, err := parsed(t, published).Derive(0)
	require.NoError(t, err)
	assert.ErrorContains(t, wallets.CheckPublicKey(serialized(t, deeper), wallets.BTCSignAlgo), "not published at m/87'")

	assert.Error(t, wallets.CheckPublicKey(point, utils.ToHash("BLS-12-381")), "an unknown algorithm was accepted")
}

func TestCoinTypeFollowsTheSource(t *testing.T) {
	coin, err := wallets.BTCCoinType(wallets.BTCSourceID)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), coin, "Bitcoin is SLIP-44 coin type 0")

	coin, err = wallets.BTCCoinType(wallets.BTCTestSourceID)
	require.NoError(t, err)
	assert.Equal(t, uint32(1), coin, "test networks are SLIP-44 coin type 1")

	for _, source := range []string{"XRP", "DOGE", "testDOGE", ""} {
		_, err := wallets.BTCCoinType(utils.ToHash(source))
		assert.Error(t, err, "source %q was accepted as a bitcoin source", source)
	}
}

func TestDerivationIsDeterministicAndPathSensitive(t *testing.T) {
	w := btcWallet(t)

	a, err := w.BTCPubKey(0, 0, 0, 0)
	require.NoError(t, err)
	again, err := w.BTCPubKey(0, 0, 0, 0)
	require.NoError(t, err)
	assert.Equal(t, a, again, "derivation is not deterministic")

	for _, c := range []struct {
		name          string
		coin, account uint32
		chain         uint8
		index         uint32
	}{
		{"different coin type", 1, 0, 0, 0},
		{"different account", 0, 1, 0, 0},
		{"different chain", 0, 0, 1, 0},
		{"different index", 0, 0, 0, 1},
	} {
		other, err := w.BTCPubKey(c.coin, c.account, c.chain, c.index)
		require.NoError(t, err, c.name)
		assert.NotEqual(t, a, other, "%s produced the same key", c.name)
	}
}

// The coordinates arrive inside an envelope, so they are untrusted. Steering
// derivation into the hardened range would silently change what the path means.
func TestDerivationRejectsOutOfRangeCoordinates(t *testing.T) {
	w := btcWallet(t)

	_, err := w.BTCPubKey(hdkeychain.HardenedKeyStart, 0, 0, 0)
	assert.Error(t, err, "a hardened coin type was accepted")

	_, err = w.BTCPubKey(0, hdkeychain.HardenedKeyStart, 0, 0)
	assert.Error(t, err, "a hardened account index was accepted")

	_, err = w.BTCPubKey(0, 0, 0, hdkeychain.HardenedKeyStart)
	assert.Error(t, err, "a hardened address index was accepted")

	_, err = w.BTCPubKey(0, 0, 2, 0)
	assert.Error(t, err, "chain 2 was accepted; only 0 and 1 exist")
}

func TestSignBTCInputProducesAVerifiableSignature(t *testing.T) {
	w := btcWallet(t)
	sighash := make([]byte, 32)
	for i := range sighash {
		sighash[i] = byte(i)
	}

	sig, err := w.SignBTCInput(1, 0, 0, 0, sighash)
	require.NoError(t, err)
	require.NotEmpty(t, sig)

	pub, err := w.BTCPubKey(1, 0, 0, 0)
	require.NoError(t, err)
	require.NoError(t, verifyDER(sig, sighash, pub), "signature does not verify under the derived key")

	// A signature from one path must not verify under another.
	otherPub, err := w.BTCPubKey(0, 0, 0, 0)
	require.NoError(t, err)
	assert.Error(t, verifyDER(sig, sighash, otherPub), "signature verified under the key of another coin type")
}

// A sighash is already a double SHA-256; anything else is a caller error.
func TestSignBTCInputRejectsAMalformedSighash(t *testing.T) {
	w := btcWallet(t)
	_, err := w.SignBTCInput(0, 0, 0, 0, []byte{0x01})
	assert.Error(t, err, "a 1-byte sighash was accepted")
}

func TestNonBTCWalletRefusesBTCOperations(t *testing.T) {
	w := &wallets.Wallet{SigningAlgo: wallets.XRPSignAlgo, PrivateKey: make([]byte, 32)}
	_, err := w.SignBTCInput(0, 0, 0, 0, make([]byte, 32))
	assert.Error(t, err)
	_, err = w.BTCPubKey(0, 0, 0, 0)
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

// publishedKeyOf is the key the machine publishes, or a failed test.
func publishedKeyOf(t *testing.T, w *wallets.Wallet) []byte {
	t.Helper()
	p, err := w.KeyExistenceProof(common.Address{})
	require.NoError(t, err)

	return p.PublicKey
}

// serialized is an extended key in BIP-32's binary serialization, as btcd
// writes it: its base58 form is those 78 bytes followed by a 4-byte checksum.
func serialized(t *testing.T, k *hdkeychain.ExtendedKey) []byte {
	t.Helper()
	raw := base58.Decode(k.String())
	require.Len(t, raw, 82)
	return raw[:78]
}

// parsed reads a key in BIP-32's binary serialization with btcd's own parser,
// independently of the machine's.
func parsed(t *testing.T, b []byte) *hdkeychain.ExtendedKey {
	t.Helper()
	payload := append(bytes.Clone(b), chainhash.DoubleHashB(b)[:4]...)
	k, err := hdkeychain.NewKeyFromString(base58.Encode(payload))
	require.NoError(t, err, "the published key does not parse as a BIP-32 extended key")
	return k
}

// common0 is the zero TEE id; KeyExistenceProof only echoes it back.
func common0() common.Address { return common.Address{} }
