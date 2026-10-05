package wallets_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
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

// btcWallet returns a new testBTC wallet.
func btcWallet(t *testing.T) *wallets.Wallet {
	t.Helper()
	return btcWalletOfType(t, wallets.TestBTCType)
}

func btcWalletOfType(t *testing.T, keyType common.Hash) *wallets.Wallet {
	t.Helper()
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	return &wallets.Wallet{
		SigningAlgo: wallets.BTCSignAlgo,
		KeyType:     keyType,
		PrivateKey:  seed,
		Status:      &wallets.WalletStatus{},
	}
}

// asKeyType returns a copy of the wallet under another key type.
func asKeyType(w *wallets.Wallet, keyType common.Hash) *wallets.Wallet {
	c := *w
	c.KeyType = keyType
	return &c
}

func TestGenerateProducesABIP32Seed(t *testing.T) {
	seed, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	_, err = hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	require.NoError(t, err, "generated material is not a usable BIP-32 seed")

	other, err := wallets.GenerateKey(wallets.BTCSignAlgo)
	require.NoError(t, err)
	assert.NotEqual(t, seed, other, "two generated seeds are identical")
}

// The published key is the Base58Check extended public key at m/87'/coin',
// with the coin the key type names.
func TestPublishedKeyIsTheWalletLevelOfItsKeyType(t *testing.T) {
	for _, c := range []struct {
		keyType common.Hash
		params  *chaincfg.Params
		coin    uint32
	}{
		{wallets.BTCType, &chaincfg.MainNetParams, 0},
		{wallets.TestBTCType, &chaincfg.TestNet3Params, 1},
	} {
		w := btcWalletOfType(t, c.keyType)
		published := publishedKeyOf(t, w)

		// Compare with btcd's own derivation and serialization.
		master, err := hdkeychain.NewMaster(w.PrivateKey, c.params)
		require.NoError(t, err)
		purpose, err := master.Derive(hdkeychain.HardenedKeyStart + wallets.BTCPurpose)
		require.NoError(t, err)
		coin, err := purpose.Derive(hdkeychain.HardenedKeyStart + c.coin)
		require.NoError(t, err)
		want, err := coin.Neuter()
		require.NoError(t, err)
		assert.Equal(t, want.String(), string(published), "the published key is not m/87'/%d'", c.coin)

		key := parsed(t, published)
		assert.False(t, key.IsPrivate(), "an extended PRIVATE key was published")
		assert.Equal(t, uint8(2), key.Depth(), "the published key is not the wallet level")
		assert.Equal(t, hdkeychain.HardenedKeyStart+c.coin, key.ChildIndex(), "the published key is not under coin %d'", c.coin)
		assert.True(t, key.IsForNet(c.params), "the published key does not carry its coin's version bytes")
	}
}

// One seed under the two key types publishes unrelated keys.
func TestTheKeyTypeChoosesTheCoin(t *testing.T) {
	w := btcWalletOfType(t, wallets.BTCType)
	mainnet := parsed(t, publishedKeyOf(t, w))
	test := parsed(t, publishedKeyOf(t, asKeyType(w, wallets.TestBTCType)))

	mainPub, err := mainnet.ECPubKey()
	require.NoError(t, err)
	testPub, err := test.ECPubKey()
	require.NoError(t, err)
	assert.NotEqual(t, mainPub.SerializeCompressed(), testPub.SerializeCompressed(),
		"the two coins share a key")
}

// A Bitcoin wallet whose key type names no coin is refused.
func TestABitcoinWalletNeedsABitcoinKeyType(t *testing.T) {
	for _, kt := range []string{"XRP", "DOGE", "testDOGE", ""} {
		w := btcWalletOfType(t, utils.ToHash(kt))
		_, err := w.PubKey()
		assert.ErrorContains(t, err, "is not a Bitcoin key type", "key type %q", kt)
		_, err = w.BTCPubKey(0, 0, 0)
		assert.Error(t, err, "key type %q derived a key", kt)
		_, err = w.SignBTCInput(0, 0, 0, make([]byte, 32))
		assert.Error(t, err, "key type %q signed", kt)
		_, err = w.Sign([]byte("backup split"))
		assert.Error(t, err, "key type %q signed a protocol message", kt)
	}

	for _, kt := range []common.Hash{wallets.BTCType, wallets.TestBTCType} {
		_, err := wallets.BTCKeyParams(kt)
		assert.NoError(t, err)
	}

	_, err := wallets.GenerateNewKey(wallet.IWalletKeyManagerKeyGenerate{
		KeyType:     utils.ToHash("XRP"),
		SigningAlgo: wallets.BTCSignAlgo,
	})
	assert.ErrorContains(t, err, "is not a Bitcoin key type")
}

// Public derivation from the published key reaches the signing keys.
func TestPublishedKeyDerivesTheSigningKeys(t *testing.T) {
	for _, kt := range []common.Hash{wallets.BTCType, wallets.TestBTCType} {
		w := btcWalletOfType(t, kt)
		published := parsed(t, publishedKeyOf(t, w))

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

			got, err := w.BTCPubKey(c.account, c.chain, c.index)
			require.NoError(t, err)
			assert.Equal(t, want.SerializeCompressed(), got,
				"account %d chain %d index %d: the signing key is not the one the published key derives",
				c.account, c.chain, c.index)
		}
	}
}

// A new key has no settings; confirmKey requires them to be empty.
func TestNewKeyHasNoSettings(t *testing.T) {
	w, err := wallets.GenerateNewKey(wallet.IWalletKeyManagerKeyGenerate{
		KeyType:     wallets.TestBTCType,
		SigningAlgo: wallets.BTCSignAlgo,
	})
	require.NoError(t, err)

	proof, err := w.KeyExistenceProof(common0())
	require.NoError(t, err)
	assert.Empty(t, proof.Settings, "a new bitcoin key carries settings")
	assert.Equal(t, common.Hash{}, common.Hash(proof.SettingsVersion), "a new bitcoin key carries a settings version")
	assert.Equal(t, wallets.TestBTCType, common.Hash(proof.KeyType), "the proof does not name the key type the key was generated for")
}

// Sign uses the key at m/87'/coin' and verifies under the published key.
func TestSignVerifiesUnderThePublishedKey(t *testing.T) {
	w := btcWallet(t)
	msg := []byte("backup split")

	sig, err := w.Sign(msg)
	require.NoError(t, err)
	require.Len(t, sig, 65, "not the recoverable [R || S || V] form the other algorithms use")
	require.NoError(t, wallets.VerifySignature(msg, sig, publishedKeyOf(t, w), wallets.BTCSignAlgo))

	// Check directly: the signature is over sha256d(msg) by the published key.
	recovered, err := crypto.SigToPub(chainhash.DoubleHashB(msg), sig)
	require.NoError(t, err)
	want, err := parsed(t, publishedKeyOf(t, w)).ECPubKey()
	require.NoError(t, err)
	assert.Equal(t, want.SerializeCompressed(), crypto.CompressPubkey(recovered),
		"the signature is not by the key at m/87'/coin' over sha256d(msg)")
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

	// The high-S form of the signature is refused.
	highS := bytes.Clone(sig)
	s := new(big.Int).SetBytes(highS[32:64])
	new(big.Int).Sub(crypto.S256().Params().N, s).FillBytes(highS[32:64])
	highS[64] ^= 1
	err = wallets.VerifySignature(msg, highS, published, wallets.BTCSignAlgo)
	assert.ErrorContains(t, err, "non-canonical", "verified a high-S signature")

	// Only a published key in Base58Check is accepted.
	leaf, err := w.BTCPubKey(0, 0, 0)
	require.NoError(t, err)
	assert.ErrorContains(t, wallets.VerifySignature(msg, sig, leaf, wallets.BTCSignAlgo), "Base58Check", "verified under a bare point")

	deeper, err := parsed(t, published).Derive(0)
	require.NoError(t, err)
	err = wallets.VerifySignature(msg, sig, []byte(deeper.String()), wallets.BTCSignAlgo)
	assert.ErrorContains(t, err, "not published at m/87'/1'")
}

func TestCheckPublicKeyFollowsTheAlgorithm(t *testing.T) {
	ecdsaKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	point := types.PubKeyToBytes(&ecdsaKey.PublicKey)
	require.NoError(t, wallets.CheckPublicKey(point, wallets.EVMSignAlgo))

	offCurve := bytes.Clone(point)
	offCurve[0] ^= 0xff
	assert.Error(t, wallets.CheckPublicKey(offCurve, wallets.EVMSignAlgo), "a point off the curve was accepted")

	for _, kt := range []common.Hash{wallets.BTCType, wallets.TestBTCType} {
		published := publishedKeyOf(t, btcWalletOfType(t, kt))
		require.NoError(t, wallets.CheckPublicKey(published, wallets.BTCSignAlgo))
		assert.Error(t, wallets.CheckPublicKey(published, wallets.EVMSignAlgo), "a bitcoin key was accepted as an EVM key")

		deeper, err := parsed(t, published).Derive(0)
		require.NoError(t, err)
		assert.ErrorContains(t, wallets.CheckPublicKey([]byte(deeper.String()), wallets.BTCSignAlgo), "not published at m/87'")
	}
	assert.Error(t, wallets.CheckPublicKey(point, wallets.BTCSignAlgo), "a bare point was accepted as a bitcoin key")

	// The version bytes must match the coin.
	mainnet := parsed(t, publishedKeyOf(t, btcWalletOfType(t, wallets.BTCType)))
	asTpub, err := mainnet.CloneWithVersion(chaincfg.TestNet3Params.HDPublicKeyID[:])
	require.NoError(t, err)
	assert.ErrorContains(t, wallets.CheckPublicKey([]byte(asTpub.String()), wallets.BTCSignAlgo), "not published at m/87'/1'")

	assert.Error(t, wallets.CheckPublicKey(point, utils.ToHash("BLS-12-381")), "an unknown algorithm was accepted")
}

func TestDerivationIsDeterministicAndPathSensitive(t *testing.T) {
	w := btcWallet(t)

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

	mainnet, err := asKeyType(w, wallets.BTCType).BTCPubKey(0, 0, 0)
	require.NoError(t, err)
	assert.NotEqual(t, a, mainnet, "the two key types derived the same leaf")
}

func TestDerivationRejectsOutOfRangeCoordinates(t *testing.T) {
	w := btcWallet(t)

	_, err := w.BTCPubKey(hdkeychain.HardenedKeyStart, 0, 0)
	assert.Error(t, err, "a hardened account index was accepted")

	_, err = w.BTCPubKey(0, 0, hdkeychain.HardenedKeyStart)
	assert.Error(t, err, "a hardened address index was accepted")

	_, err = w.BTCPubKey(0, 2, 0)
	assert.Error(t, err, "chain 2 was accepted; only 0 and 1 exist")
}

func TestSignBTCInputProducesAVerifiableSignature(t *testing.T) {
	w := btcWallet(t)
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

	otherPub, err := w.BTCPubKey(0, 0, 1)
	require.NoError(t, err)
	assert.Error(t, verifyDER(sig, sighash, otherPub), "signature verified under the key of another address")
}

// Input signatures match btcec's RFC 6979 signatures byte for byte.
func TestSignBTCInputIsDeterministicRFC6979(t *testing.T) {
	w := btcWallet(t)
	params, err := wallets.BTCKeyParams(w.KeyType)
	require.NoError(t, err)

	for i := range 64 {
		sighash := make([]byte, 32)
		_, err := rand.Read(sighash)
		require.NoError(t, err)
		index := uint32(i)

		sig, err := w.SignBTCInput(0, 0, index, sighash)
		require.NoError(t, err)
		again, err := w.SignBTCInput(0, 0, index, sighash)
		require.NoError(t, err)
		require.Equal(t, sig, again, "signing the same sighash twice gave two signatures")

		leaf, err := wallets.BTCDeriveKey(w.PrivateKey, params, 0, 0, index)
		require.NoError(t, err)
		priv, err := leaf.ECPrivKey()
		require.NoError(t, err)
		want := btcecdsa.Sign(priv, sighash).Serialize()
		require.Equal(t, want, sig, "the signature is not btcec's RFC 6979 signature")

		parsedSig, err := btcecdsa.ParseDERSignature(sig)
		require.NoError(t, err, "not strict DER")
		s := parsedSig.S()
		require.False(t, s.IsOverHalfOrder(), "a high-S signature")
		require.True(t, parsedSig.Verify(sighash, priv.PubKey()))
	}
}

func TestSignBTCInputRejectsAMalformedSighash(t *testing.T) {
	w := btcWallet(t)
	_, err := w.SignBTCInput(0, 0, 0, []byte{0x01})
	assert.Error(t, err, "a 1-byte sighash was accepted")
}

func TestNonBTCWalletRefusesBTCOperations(t *testing.T) {
	w := &wallets.Wallet{SigningAlgo: wallets.XRPSignAlgo, KeyType: wallets.TestBTCType, PrivateKey: make([]byte, 32)}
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

// publishedKeyOf returns the wallet's published key.
func publishedKeyOf(t *testing.T, w *wallets.Wallet) []byte {
	t.Helper()
	p, err := w.KeyExistenceProof(common.Address{})
	require.NoError(t, err)

	return p.PublicKey
}

// parsed parses a published key with btcd's parser.
func parsed(t *testing.T, b []byte) *hdkeychain.ExtendedKey {
	t.Helper()
	k, err := hdkeychain.NewKeyFromString(string(b))
	require.NoError(t, err, "the published key does not parse as a Base58Check BIP-32 extended key")
	return k
}

// common0 is the zero TEE ID.
func common0() common.Address { return common.Address{} }
