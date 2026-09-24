package types

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/flare-foundation/go-flare-common/pkg/abicoder"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
	"github.com/flare-foundation/go-flare-common/pkg/tee/structs/payments"
)

// ParseXRPLPaymentInstruction decodes the payment instruction payload into the
// XRPL struct representation.
func ParseXRPLPaymentInstruction(data *instruction.DataFixed) (payments.ITeePaymentsPaymentInstructionMessage, error) {
	arg := payments.MessageArguments[op.Pay]

	var instruction payments.ITeePaymentsPaymentInstructionMessage
	err := abicoder.DecodeTo(arg, data.OriginalMessage, &instruction)
	if err != nil {
		return payments.ITeePaymentsPaymentInstructionMessage{}, err
	}

	return instruction, nil
}

type XRPSignResponse []map[string]any

// BTCSignResponse is what the machine returns for a signed bitcoin batch: one
// signature per input, per key it holds.
//
// It is not a signed transaction, because a machine cannot produce one — the
// witness needs k machines and no machine has the others' signatures. The
// facilitator assembles.
type BTCSignResponse struct {
	Txid       common.Hash            `json:"txid"`
	Signatures []BTCSignatureResponse `json:"signatures"`
}

// BTCSignatureResponse is one input's signature.
type BTCSignatureResponse struct {
	KeyID     uint64        `json:"keyId"`
	Index     int           `json:"index"`
	Signature hexutil.Bytes `json:"signature"`
	PubKey    hexutil.Bytes `json:"pubKey"`
}
