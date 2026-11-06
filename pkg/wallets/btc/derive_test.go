package btc

import (
	"testing"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/flare-foundation/go-flare-common/pkg/btc/account"
	"github.com/stretchr/testify/require"
)

// The constant-time derivation produces the same keys and chain codes as
// btcd's hdkeychain.
func TestDerivationMatchesHDKeychain(t *testing.T) {
	for _, params := range []*chaincfg.Params{&chaincfg.MainNetParams, &chaincfg.TestNet3Params} {
		for _, c := range []struct {
			account uint32
			chain   uint8
			index   uint32
		}{
			{0, 0, 0},
			{0, 1, 0},
			{3, 1, 7},
			{2, 0, 1 << 30},
		} {
			seed, err := GenerateSeed()
			require.NoError(t, err)

			got, err := deriveKey(seed, params, c.account, c.chain, c.index)
			require.NoError(t, err)

			ref, err := hdkeychain.NewMaster(seed, params)
			require.NoError(t, err)
			coinType, err := account.CoinTypeFor(params)
			require.NoError(t, err)
			path := []uint32{
				hdkeychain.HardenedKeyStart + account.Purpose,
				hdkeychain.HardenedKeyStart + coinType,
				c.account, uint32(c.chain), c.index,
			}
			for _, i := range path {
				ref, err = ref.Derive(i)
				require.NoError(t, err)
			}
			refPriv, err := ref.ECPrivKey()
			require.NoError(t, err)

			gotKey, wantKey := got.key.Bytes(), refPriv.Key.Bytes()
			require.Equal(t, wantKey, gotKey, "private key differs at %v", path)
			require.Equal(t, ref.ChainCode(), got.chainCode[:], "chain code differs at %v", path)

			pub, err := publicKey(&got.key)
			require.NoError(t, err)
			require.Equal(t, refPriv.PubKey().SerializeCompressed(), pub, "public key differs at %v", path)
		}
	}
}

func TestNewMasterChecksTheSeedLength(t *testing.T) {
	for _, n := range []int{hdkeychain.MinSeedBytes - 1, hdkeychain.MaxSeedBytes + 1} {
		_, err := newMaster(make([]byte, n))
		require.ErrorIs(t, err, hdkeychain.ErrInvalidSeedLen, "seed of %d bytes", n)
	}
	for _, n := range []int{hdkeychain.MinSeedBytes, hdkeychain.MaxSeedBytes} {
		_, err := newMaster(make([]byte, n))
		require.NoError(t, err, "seed of %d bytes", n)
	}
}
