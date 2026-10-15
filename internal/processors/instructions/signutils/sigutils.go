package signutils

import (
	"crypto/ecdsa"
	"errors"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	walletstorage "github.com/flare-foundation/fcc-node/internal/wallets"
	"github.com/flare-foundation/fcc-node/pkg/processorutils"
	wallets "github.com/flare-foundation/fcc-node/pkg/wallets"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/structs/walletpayments"
	"github.com/flare-foundation/go-flare-common/pkg/tee/xrpl"
	"github.com/flare-foundation/go-flare-common/pkg/xrpl/signing"
	"github.com/flare-foundation/go-flare-common/pkg/xrpl/signing/secp256k1"
	"github.com/flare-foundation/go-flare-common/pkg/xrpl/signing/signer"
)

// loadKeys fetches the keys for keyIDs and checks that each has one of the key
// types, the signing algorithm and the instruction's cosigners. Must be called
// with the storage read lock held. The returned keys are copies.
func loadKeys(storage *walletstorage.Storage, walletID [32]byte, keyIDs []uint64, dataFixed *instruction.DataFixed, keyTypes []common.Hash, signingAlgo common.Hash) ([]*wallets.Wallet, error) {
	keys := make([]*wallets.Wallet, 0, len(keyIDs))
	for _, keyID := range keyIDs {
		idPair := wallets.KeyIDPair{WalletID: common.Hash(walletID), KeyID: keyID}
		key, err := storage.Get(idPair)
		if err != nil {
			return nil, err
		}

		if !slices.Contains(keyTypes, key.KeyType) {
			return nil, errors.New("key type does not allow the action")
		}
		if key.SigningAlgo != signingAlgo {
			return nil, errors.New("key's signing algorithm does not allow the action")
		}
		if err := processorutils.CheckMatchingCosigners(dataFixed.Cosigners, key.Cosigners, dataFixed.CosignersThreshold, key.CosignersThreshold); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// xrplPrivateKeys converts the keys to secp256k1 private keys.
func xrplPrivateKeys(keys []*wallets.Wallet) ([]*ecdsa.PrivateKey, error) {
	privateKeys := make([]*ecdsa.PrivateKey, 0, len(keys))
	for _, key := range keys {
		sk, err := crypto.ToECDSA(key.PrivateKey)
		if err != nil {
			return nil, err
		}
		privateKeys = append(privateKeys, sk)
	}
	return privateKeys, nil
}

// buildSignedXRPLTx constructs and signs a multisig XRPL transaction for the
// given fee schedule try index.
func buildSignedXRPLTx(inst walletpayments.IPaymentsPaymentInstructionMessage, privateKeys []*ecdsa.PrivateKey, try int) (map[string]any, error) {
	tx, err := xrpl.PaymentTxFromInstruction(inst, try)
	if err != nil {
		return nil, err
	}

	if tx["TransactionType"] == "Payment" {
		if err := xrpl.CheckNativePayment(tx); err != nil {
			return nil, err
		}
	}

	signerItems := make([]*signer.Signer, 0, len(privateKeys))
	for _, sk := range privateKeys {
		sigItem, err := secp256k1.SignTxMultisig(tx, sk)
		if err != nil {
			return nil, err
		}
		signerItems = append(signerItems, sigItem)
	}

	signerItems, check := signer.Sort(signerItems)
	if len(check) != 0 {
		return nil, errors.New("invalid signer item") // cannot happen
	}

	return signing.JoinMultisigJSON(tx, signerItems)
}
