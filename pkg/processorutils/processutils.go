package processorutils

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/flare-foundation/fcc-node/internal/settings"
	"github.com/flare-foundation/fcc-node/pkg/types"
	"github.com/flare-foundation/go-flare-common/pkg/tee/instruction"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"
)

type QueueID string

const (
	Main   QueueID = "main"
	Direct QueueID = "direct"
	Backup QueueID = "backup"
)

type validRequestType interface {
	instruction.DataFixed | types.DirectInstruction
}

func Parse[T validRequestType](message []byte) (*T, error) {
	var maxBodySize int
	switch any(new(T)).(type) {
	case *instruction.DataFixed:
		maxBodySize = settings.MaxInstructionSize
	case *types.DirectInstruction:
		maxBodySize = settings.MaxActionSize
	default:
		return nil, errors.New("invalid request type")
	}

	// Check if the request body size exceeds the limit.
	if len(message) > maxBodySize {
		return nil, errors.New("request too large")
	}
	if err := types.CheckMessage(message); err != nil {
		return nil, err
	}

	var req T
	err := json.Unmarshal(message, &req)
	if err != nil {
		return nil, fmt.Errorf("invalid JSON, %v", err)
	}

	return &req, nil
}

// flareOPPrefix marks Flare-reserved op types; these never reach an extension.
const flareOPPrefix = "F_"

// CheckForwardable rejects op types with the reserved F_ prefix.
func CheckForwardable(opType common.Hash) error {
	if bytes.HasPrefix(opType[:], []byte(flareOPPrefix)) {
		return fmt.Errorf("reserved op type %s not supported in extension mode", op.HashToOPType(opType))
	}

	return nil
}

// CheckDirectTag rejects instruction tags on direct actions: the result hash
// omits type and op pair, so the result could pass as an instruction's under a
// proxy-chosen ID.
func CheckDirectTag(tag types.SubmissionTag) error {
	if tag == types.Threshold || tag == types.End {
		return fmt.Errorf("submission tag %s not allowed for direct actions", tag)
	}

	return nil
}

// opOf returns a's op pair, or zero if its message does not parse.
func opOf(a *types.Action) types.OpID {
	id, err := types.GetOpID(a)
	if err != nil {
		return types.OpID{} // decoding may stop midway, leaving a partial pair
	}
	return id
}

// Invalid creates action result for invalid action.
func Invalid(a *types.Action, err error) types.ActionResult {
	return errResult(a, 0, err)
}

// DeadlineExceeded creates an action result indicating the extension timed out.
func DeadlineExceeded(a *types.Action, err error) types.ActionResult {
	return errResult(a, 3, err)
}

// Duplicate creates action result for a repeated instruction action.
func Duplicate(a *types.Action, err error) types.ActionResult {
	return errResult(a, types.StatusDuplicate, err)
}

func errResult(a *types.Action, status uint8, err error) types.ActionResult {
	id := opOf(a)
	return types.ActionResult{
		ID:            a.Data.ID,
		SubmissionTag: a.Data.SubmissionTag,
		Status:        status,
		Version:       settings.EncodingVersion,
		Log:           err.Error(),
		OPType:        id.OPType,
		OPCommand:     id.OPCommand,
	}
}

// CheckAndAdapt normalizes variable messages and validates associated arrays.
func CheckAndAdapt(a *types.Action) error {
	if len(a.Signatures) > settings.MaxVariableMessages ||
		len(a.Timestamps) > settings.MaxVariableMessages ||
		len(a.AdditionalVariableMessages) > settings.MaxVariableMessages {
		return fmt.Errorf("per-signer entry count exceeds limit of %d (signatures=%d, timestamps=%d, messages=%d)",
			settings.MaxVariableMessages, len(a.Signatures), len(a.Timestamps), len(a.AdditionalVariableMessages))
	}

	if len(a.AdditionalVariableMessages) == 0 {
		a.AdditionalVariableMessages = make([]hexutil.Bytes, len(a.Signatures))
	}

	switch {
	case len(a.Timestamps) != len(a.AdditionalVariableMessages), len(a.Timestamps) != len(a.Signatures):
		return errors.New("unaligned providers' data")
	}

	var totalVariableSize int
	for _, msg := range a.AdditionalVariableMessages {
		totalVariableSize += len(msg)
	}
	if totalVariableSize > settings.MaxVariableMessageSize {
		return fmt.Errorf("total variable messages size %d exceeds limit of %d bytes", totalVariableSize, settings.MaxVariableMessageSize)
	}

	return nil
}

// CheckMatchingCosigners provided cosigners match the expected cosigners.
func CheckMatchingCosigners(expectedCosigners, cosigners []common.Address, expectedThreshold, threshold uint64) error {
	for _, cosigner := range expectedCosigners {
		if !slices.Contains(cosigners, cosigner) {
			return errors.New("provided cosigners do not match saved cosigners")
		}
	}
	if len(expectedCosigners) != len(cosigners) {
		return errors.New("the number of provided cosigners does not match the number of saved cosigners")
	}
	if expectedThreshold != threshold {
		return fmt.Errorf("the threshold of provided cosigners does not match the threshold of saved cosigners, %d != %d", expectedThreshold, threshold)
	}

	return nil
}
