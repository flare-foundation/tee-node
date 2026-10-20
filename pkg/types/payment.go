package types

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/flare-foundation/go-flare-common/pkg/abicoder"
	"github.com/flare-foundation/go-flare-common/pkg/btc/multisig"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
	"github.com/flare-foundation/go-flare-common/pkg/tee/structs/walletpayments"
)

// ParseXRPLPaymentInstruction decodes the payment instruction payload into the
// XRPL struct representation.
func ParseXRPLPaymentInstruction(data *instruction.DataFixed) (walletpayments.IPaymentsPaymentInstructionMessage, error) {
	arg := walletpayments.MessageArguments[op.Pay]

	var instruction walletpayments.IPaymentsPaymentInstructionMessage
	err := abicoder.DecodeTo(arg, data.OriginalMessage, &instruction)
	if err != nil {
		return walletpayments.IPaymentsPaymentInstructionMessage{}, err
	}

	return instruction, nil
}

type XRPSignResponse []map[string]any

// BTCSignResponse holds a machine's signatures for a bitcoin proposal, one per
// input for each of its keys. The facilitator assembles the witnesses.
type BTCSignResponse struct {
	// TxID is the transaction's ID in internal byte order, the reverse of the
	// form block explorers display.
	TxID       common.Hash            `json:"txid"`
	Signatures []BTCSignatureResponse `json:"signatures"`
}

// BTCSignatureResponse is one key's signature over one input. The embedded
// signature's fields are encoded at the same level as keyId.
type BTCSignatureResponse struct {
	// KeyID is the wallet key that produced the signature, as the chain numbers
	// the wallet's keys.
	KeyID uint64 `json:"keyId"`
	multisig.InputSignature
}
