package btc

import (
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// verifySignature rejects faulty and non-standard signatures.
func TestASignatureThatDoesNotVerifyIsNotReleased(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	other, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	sighash := make([]byte, 32)
	sighash[0] = 0x5a

	der, err := signSighash(&priv.Key, priv.PubKey().SerializeCompressed(), sighash)
	require.NoError(t, err)
	require.NoError(t, verifySignature(priv.PubKey(), sighash, der))

	// One flipped bit in R or S.
	sig, err := btcecdsa.ParseDERSignature(der)
	require.NoError(t, err)
	r, s := sig.R(), sig.S()
	var flipped btcec.ModNScalar
	flipped.SetInt(1)
	s.Add(&flipped)
	faultyS := btcecdsa.NewSignature(&r, &s).Serialize()
	assert.ErrorContains(t, verifySignature(priv.PubKey(), sighash, faultyS), "does not verify")

	// Under another key, or over another sighash.
	assert.ErrorContains(t, verifySignature(other.PubKey(), sighash, der), "does not verify")
	otherHash := append([]byte{}, sighash...)
	otherHash[31] ^= 1
	assert.ErrorContains(t, verifySignature(priv.PubKey(), otherHash, der), "does not verify")

	// Not strict DER: a trailing byte.
	assert.ErrorContains(t, verifySignature(priv.PubKey(), sighash, append(append([]byte{}, der...), 0x00)), "not strict DER")

	// High S is non-standard.
	r, s = sig.R(), sig.S()
	s.Negate()
	highS := btcecdsa.NewSignature(&r, &s)
	assert.ErrorContains(t, verifySignature(priv.PubKey(), sighash, serializeUnnormalized(t, highS)), "high S")
}

// serializeUnnormalized returns a signature's DER without low-S normalization.
func serializeUnnormalized(t *testing.T, sig *btcecdsa.Signature) []byte {
	t.Helper()
	r, s := sig.R(), sig.S()
	rb, sb := r.Bytes(), s.Bytes()
	canon := func(b []byte) []byte {
		for len(b) > 1 && b[0] == 0 && b[1]&0x80 == 0 {
			b = b[1:]
		}
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return b
	}
	rc, sc := canon(rb[:]), canon(sb[:])
	out := make([]byte, 0, 6+len(rc)+len(sc))
	out = append(out, 0x30, byte(4+len(rc)+len(sc)), 0x02, byte(len(rc)))
	out = append(out, rc...)
	out = append(out, 0x02, byte(len(sc)))
	return append(out, sc...)
}
