package btcenvelope_test

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/fcc-node/pkg/btcenvelope"
	"github.com/flare-foundation/fcc-node/pkg/utils"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const chainID = uint64(31337)

var proposerKey, _ = crypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe512961708279e94e4c1a0f4f0f8f8f")

// key is a stand-in signing key of the right length. It need not parse: the
// envelope checks the set's shape, and keys are parsed where they are used.
func key(b byte) []byte { return bytes.Repeat([]byte{b}, btcenvelope.ExtendedKeyLen) }

// sample is a valid envelope.
func sample() btcenvelope.Envelope {
	return btcenvelope.Envelope{
		Version:            1,
		WalletID:           [32]byte{0x01},
		SourceID:           utils.ToHash("testBTC"),
		AccountIndex:       2,
		SequencePosition:   5,
		EligibleGeneration: 1,
		PaymentCount:       1,
		Nonce:              7,
		Attempt:            1,
		RawUnsignedTx:      []byte{0x03, 0x00, 0x00, 0x00},
		Inputs:             []csp.Input{{Txid: [32]byte{0x77}, Vout: 1, ValueSat: 5_000, Chain: 0, Index: 3}},
		ProposerAddress:    crypto.PubkeyToAddress(proposerKey.PublicKey),
		Escrow:             csp.Escrow{CustodianPubKey: []byte{}},
		ParentXpubs:        [][]byte{key(0xa), key(0xb), key(0xc)},
		Threshold:          2,
	}
}

// packOf is envelope ‖ signature over the envelope's hash, signed by key.
func packOf(t *testing.T, e btcenvelope.Envelope, signerHex string) []byte {
	t.Helper()
	key, err := crypto.HexToECDSA(signerHex)
	require.NoError(t, err)
	raw, err := e.Encode()
	require.NoError(t, err)
	h, err := e.Hash(chainID)
	require.NoError(t, err)
	sig, err := crypto.Sign(accounts.TextHash(h[:]), key)
	require.NoError(t, err)
	return append(raw, sig...)
}

const proposerHex = "4c0883a69102937d6231471b5dbb6204fe512961708279e94e4c1a0f4f0f8f8f"

// instructionFor is the chain's record of a decided package.
func instructionFor(e btcenvelope.Envelope, pkg []byte) csp.Instruction {
	return csp.Instruction{
		WalletID: e.WalletID, SourceID: e.SourceID, AccountIndex: e.AccountIndex,
		SequencePosition: e.SequencePosition, Attempt: e.Attempt,
		AnchorIndex: e.AnchorIndex, Nonce: e.Nonce,
		PackageHash: crypto.Keccak256Hash(pkg),
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	e := sample()
	raw, err := e.Encode()
	require.NoError(t, err)

	got, err := btcenvelope.Decode(raw)
	require.NoError(t, err)
	assert.Equal(t, e, got)
}

// Trailing bytes would let two byte strings decode to one envelope, and the
// hash would no longer identify it.
func TestDecodeRejectsTrailingBytes(t *testing.T) {
	raw, err := sample().Encode()
	require.NoError(t, err)

	_, err = btcenvelope.Decode(append(raw, 0x00))
	assert.Error(t, err)
}

// The csp rules still apply to the part of the envelope csp defines.
func TestValidateKeepsTheBaseEnvelopeRules(t *testing.T) {
	e := sample()
	e.RawUnsignedTx = nil
	assert.Error(t, e.Validate(), "an envelope without a transaction was accepted")

	e = sample()
	e.Inputs[0].Chain = 2
	assert.Error(t, e.Validate(), "an input on chain 2 was accepted")
}

func TestValidateRejectsUnusableSigningSets(t *testing.T) {
	tooMany := make([][]byte, btcenvelope.MaxSigners+1)
	for i := range tooMany {
		tooMany[i] = key(byte(i))
	}
	// The same chain code and key under another parent fingerprint.
	refingerprinted := key(1)
	refingerprinted[5] ^= 0xff
	for _, c := range []struct {
		name      string
		signers   [][]byte
		threshold uint32
	}{
		{"no signing keys", nil, 1},
		{"more keys than a multisig script holds", tooMany, 2},
		{"zero threshold", [][]byte{key(1), key(2)}, 0},
		{"threshold above n", [][]byte{key(1), key(2)}, 3},
		{"a key of the wrong length", [][]byte{key(1), key(2)[:77]}, 1},
		{"a repeated key", [][]byte{key(1), key(2), key(1)}, 2},
		{"a repeated key under other metadata", [][]byte{key(1), key(2), refingerprinted}, 2},
	} {
		e := sample()
		e.ParentXpubs, e.Threshold = c.signers, c.threshold
		assert.Error(t, e.Validate(), c.name)
		_, err := e.Encode()
		assert.Error(t, err, "%s: an invalid envelope was encoded", c.name)
	}
}

// The proposer signs the hash, so the hash must commit to the signing set;
// otherwise the set could change under a valid signature.
func TestHashCommitsToTheSigningSet(t *testing.T) {
	base, err := sample().Hash(chainID)
	require.NoError(t, err)

	otherKey := sample()
	otherKey.ParentXpubs = [][]byte{key(0xa), key(0xb), key(0xd)}
	h, err := otherKey.Hash(chainID)
	require.NoError(t, err)
	assert.NotEqual(t, base, h, "changing a signing key left the hash unchanged")

	otherThreshold := sample()
	otherThreshold.Threshold = 3
	h, err = otherThreshold.Hash(chainID)
	require.NoError(t, err)
	assert.NotEqual(t, base, h, "changing the threshold left the hash unchanged")

	h, err = sample().Hash(chainID + 1)
	require.NoError(t, err)
	assert.NotEqual(t, base, h, "the hash is not bound to the chain")
}

func TestBindPackageAcceptsTheDecidedPackage(t *testing.T) {
	e := sample()
	pkg := packOf(t, e, proposerHex)

	got, err := btcenvelope.BindPackage(instructionFor(e, pkg), pkg, chainID)
	require.NoError(t, err)
	assert.Equal(t, e, got)
}

func TestBindPackageRejectsOtherBytes(t *testing.T) {
	e := sample()
	instr := instructionFor(e, packOf(t, e, proposerHex))

	changed := sample()
	changed.Threshold = 3
	_, err := btcenvelope.BindPackage(instr, packOf(t, changed, proposerHex), chainID)
	assert.ErrorContains(t, err, "does not match the finalized package hash")
}

func TestBindPackageRejectsAnUnsignedPackage(t *testing.T) {
	bare, err := sample().Encode()
	require.NoError(t, err)

	_, err = btcenvelope.BindPackage(instructionFor(sample(), bare), bare, chainID)
	assert.ErrorContains(t, err, "carries no proposer signature")
}

func TestBindPackageRejectsASignatureByAnotherParty(t *testing.T) {
	e := sample()
	pkg := packOf(t, e, "8f2a55949038a9610f50fb23b5883af3b4ecb3c3bb792cbcefbd1542c692be63")

	_, err := btcenvelope.BindPackage(instructionFor(e, pkg), pkg, chainID)
	assert.ErrorContains(t, err, "but names")
}

func TestBindPackageRejectsAnIdentityMismatch(t *testing.T) {
	e := sample()
	pkg := packOf(t, e, proposerHex)

	for _, c := range []struct {
		name   string
		mutate func(*csp.Instruction)
	}{
		{"wallet", func(i *csp.Instruction) { i.WalletID = [32]byte{0x02} }},
		{"source", func(i *csp.Instruction) { i.SourceID = utils.ToHash("BTC") }},
		{"account", func(i *csp.Instruction) { i.AccountIndex++ }},
		{"sequence position", func(i *csp.Instruction) { i.SequencePosition++ }},
		{"attempt", func(i *csp.Instruction) { i.Attempt++ }},
	} {
		instr := instructionFor(e, pkg)
		c.mutate(&instr)
		_, err := btcenvelope.BindPackage(instr, pkg, chainID)
		assert.ErrorContains(t, err, "envelope identity does not match the instruction", c.name)
	}
}

func TestSplitPackageSeparatesTheSignature(t *testing.T) {
	e := sample()
	pkg := packOf(t, e, proposerHex)

	got, sig, err := btcenvelope.SplitPackage(pkg)
	require.NoError(t, err)
	assert.Equal(t, e, got)
	assert.Len(t, sig, csp.ProposerSigLen)

	bare, err := e.Encode()
	require.NoError(t, err)
	_, sig, err = btcenvelope.SplitPackage(bare)
	require.NoError(t, err)
	assert.Nil(t, sig, "a bare envelope reported a signature")
}
