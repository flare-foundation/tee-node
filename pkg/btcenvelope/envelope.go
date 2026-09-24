// Package btcenvelope defines the Bitcoin signing envelope a machine receives
// with a CSP signing instruction.
//
// It is go-flare-common's csp.Envelope with two fields appended: the wallet's n
// published extended public keys and its multisig threshold. Carrying them in
// the envelope lets a machine rebuild the k-of-n witness script of every input
// it signs without holding any wallet state beyond its own key.
//
// Like everything else in a proposal, both are claims. The machine relies on
// the FDC verifier having checked them against the wallet's registered keys
// before the chain finalized the package hash, and BindPackage ties the
// envelope to that hash.
//
// The encoding is csp's with the two fields appended to the tuple, so the type
// can move into go-flare-common without changing a byte.
package btcenvelope

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/flare-foundation/go-flare-common/pkg/btc/csp"
	"github.com/flare-foundation/go-flare-common/pkg/signing"

	"github.com/flare-foundation/fcc-node/pkg/utils"
)

// MaxSigners is the largest n a k-of-n witness script can have: OP_CHECKMULTISIG
// takes at most 20 public keys.
const MaxSigners = 20

// ExtendedKeyLen is the length of an extended key in BIP-32's serialization
// format: version, depth, parent fingerprint, child number, chain code and key.
const ExtendedKeyLen = 78

// chainCodeOffset is where an extended key's chain code starts. What precedes
// it is metadata; the chain code and key are what every child derives from.
const chainCodeOffset = 13

// Envelope is a proposed Bitcoin transaction together with everything a machine
// needs to sign it.
type Envelope struct {
	Version            uint16
	WalletID           [32]byte
	SourceID           [32]byte
	AccountIndex       uint32
	SequencePosition   uint64
	EligibleGeneration uint64
	InstructionType    uint8
	PaymentCount       uint32
	AnchorIndex        uint32
	Nonce              uint64
	Attempt            uint32
	RawUnsignedTx      []byte
	Inputs             []csp.Input
	ProposerAddress    common.Address
	// Escrow is present only for the escrow instruction kinds; see csp.Escrow.
	Escrow csp.Escrow

	// ParentXpubs are the wallet's n published extended public keys, one per
	// key, each in its ExtendedKeyLen-byte BIP-32 serialization. Their order
	// carries no meaning: the keys derived from them are sorted (BIP-67) when
	// the witness script is built.
	ParentXpubs [][]byte
	// Threshold is k, the number of signatures a witness needs.
	Threshold uint32
}

var envelopeArgs abi.Arguments

func init() {
	tupleTy, err := abi.NewType("tuple", "", []abi.ArgumentMarshaling{
		{Name: "version", Type: "uint16"},
		{Name: "walletId", Type: "bytes32"},
		{Name: "sourceId", Type: "bytes32"},
		{Name: "accountIndex", Type: "uint32"},
		{Name: "sequencePosition", Type: "uint64"},
		{Name: "eligibleGeneration", Type: "uint64"},
		{Name: "instructionType", Type: "uint8"},
		{Name: "paymentCount", Type: "uint32"},
		{Name: "anchorIndex", Type: "uint32"},
		{Name: "nonce", Type: "uint64"},
		{Name: "attempt", Type: "uint32"},
		{Name: "rawUnsignedTx", Type: "bytes"},
		{Name: "inputs", Type: "tuple[]", Components: []abi.ArgumentMarshaling{
			{Name: "txid", Type: "bytes32"},
			{Name: "vout", Type: "uint32"},
			{Name: "valueSat", Type: "uint64"},
			{Name: "chain", Type: "uint8"},
			{Name: "index", Type: "uint32"},
			{Name: "isEscrow", Type: "bool"},
		}},
		{Name: "proposerAddress", Type: "address"},
		{Name: "escrow", Type: "tuple", Components: []abi.ArgumentMarshaling{
			{Name: "preimageHash", Type: "bytes32"},
			{Name: "custodianPubKey", Type: "bytes"},
			{Name: "timeout", Type: "uint64"},
			{Name: "chain", Type: "uint8"},
			{Name: "index", Type: "uint32"},
		}},
		{Name: "parentXpubs", Type: "bytes[]"},
		{Name: "threshold", Type: "uint32"},
	})
	if err != nil {
		panic("building envelope ABI type: " + err.Error())
	}
	envelopeArgs = abi.Arguments{{Type: tupleTy}}
}

// The abi* types mirror the public ones field for field, with the tags the ABI
// codec needs, so that a plain conversion moves between them.
type abiInput struct {
	Txid     [32]byte `abi:"txid"`
	Vout     uint32   `abi:"vout"`
	ValueSat uint64   `abi:"valueSat"`
	Chain    uint8    `abi:"chain"`
	Index    uint32   `abi:"index"`
	IsEscrow bool     `abi:"isEscrow"`
}

type abiEscrow struct {
	PreimageHash    [32]byte `abi:"preimageHash"`
	CustodianPubKey []byte   `abi:"custodianPubKey"`
	Timeout         uint64   `abi:"timeout"`
	Chain           uint8    `abi:"chain"`
	Index           uint32   `abi:"index"`
}

type abiEnvelope struct {
	Version            uint16         `abi:"version"`
	WalletID           [32]byte       `abi:"walletId"`
	SourceID           [32]byte       `abi:"sourceId"`
	AccountIndex       uint32         `abi:"accountIndex"`
	SequencePosition   uint64         `abi:"sequencePosition"`
	EligibleGeneration uint64         `abi:"eligibleGeneration"`
	InstructionType    uint8          `abi:"instructionType"`
	PaymentCount       uint32         `abi:"paymentCount"`
	AnchorIndex        uint32         `abi:"anchorIndex"`
	Nonce              uint64         `abi:"nonce"`
	Attempt            uint32         `abi:"attempt"`
	RawUnsignedTx      []byte         `abi:"rawUnsignedTx"`
	Inputs             []abiInput     `abi:"inputs"`
	ProposerAddress    common.Address `abi:"proposerAddress"`
	Escrow             abiEscrow      `abi:"escrow"`
	ParentXpubs        [][]byte       `abi:"parentXpubs"`
	Threshold          uint32         `abi:"threshold"`
}

// base is the envelope without its signing set, the shape csp validates.
func (e Envelope) base() csp.Envelope {
	return csp.Envelope{
		Version:            e.Version,
		WalletID:           e.WalletID,
		SourceID:           e.SourceID,
		AccountIndex:       e.AccountIndex,
		SequencePosition:   e.SequencePosition,
		EligibleGeneration: e.EligibleGeneration,
		InstructionType:    e.InstructionType,
		PaymentCount:       e.PaymentCount,
		AnchorIndex:        e.AnchorIndex,
		Nonce:              e.Nonce,
		Attempt:            e.Attempt,
		RawUnsignedTx:      e.RawUnsignedTx,
		Inputs:             e.Inputs,
		ProposerAddress:    e.ProposerAddress,
		Escrow:             e.Escrow,
	}
}

// Validate rejects an envelope that cannot describe a signable transaction.
//
// The signing set is checked for shape only. Whether the keys parse, and
// whether they are this wallet's, is decided where they are used.
func (e Envelope) Validate() error {
	if err := e.base().Validate(); err != nil {
		return err
	}
	n := len(e.ParentXpubs)
	if n == 0 {
		return errors.New("envelope has no signing keys")
	}
	if n > MaxSigners {
		return fmt.Errorf("%d signing keys exceeds the %d a multisig script can hold", n, MaxSigners)
	}
	if e.Threshold < 1 || int(e.Threshold) > n {
		return fmt.Errorf("threshold %d is out of range for %d signing keys", e.Threshold, n)
	}
	// A repeated key lets one holder fill several signature slots, so a k-of-n
	// with repeats is not a genuine k-of-n. Keys are compared on their chain
	// code and key only, since the same key under other metadata derives the
	// same key at every address.
	seen := make(map[string]struct{}, n)
	for i, k := range e.ParentXpubs {
		if len(k) != ExtendedKeyLen {
			return fmt.Errorf("signing key %d is %d bytes, not a %d-byte extended key", i, len(k), ExtendedKeyLen)
		}
		id := string(k[chainCodeOffset:])
		if _, dup := seen[id]; dup {
			return fmt.Errorf("signing key %d is a duplicate", i)
		}
		seen[id] = struct{}{}
	}
	return nil
}

// Encode returns the canonical bytes.
func (e Envelope) Encode() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	ins := make([]abiInput, len(e.Inputs))
	for i, in := range e.Inputs {
		ins[i] = abiInput(in)
	}
	packed, err := envelopeArgs.Pack(abiEnvelope{
		Version:            e.Version,
		WalletID:           e.WalletID,
		SourceID:           e.SourceID,
		AccountIndex:       e.AccountIndex,
		SequencePosition:   e.SequencePosition,
		EligibleGeneration: e.EligibleGeneration,
		InstructionType:    e.InstructionType,
		PaymentCount:       e.PaymentCount,
		AnchorIndex:        e.AnchorIndex,
		Nonce:              e.Nonce,
		Attempt:            e.Attempt,
		RawUnsignedTx:      e.RawUnsignedTx,
		Inputs:             ins,
		ProposerAddress:    e.ProposerAddress,
		Escrow:             abiEscrow(e.Escrow),
		ParentXpubs:        e.ParentXpubs,
		Threshold:          e.Threshold,
	})
	if err != nil {
		return nil, fmt.Errorf("encoding envelope: %w", err)
	}
	return packed, nil
}

// Hash is the proposal hash the proposer signs: domain-separated as a CSP
// proposal and bound to chainID, so a proposal from one network cannot be
// replayed onto another.
func (e Envelope) Hash(chainID uint64) (common.Hash, error) {
	encoded, err := e.Encode()
	if err != nil {
		return common.Hash{}, err
	}
	h, err := signing.NewPayload(signing.CSPProposal, chainID, [32]byte(crypto.Keccak256Hash(encoded))).Hash()
	if err != nil {
		return common.Hash{}, fmt.Errorf("hashing envelope: %w", err)
	}
	return h, nil
}

// Decode parses canonical bytes back into an Envelope.
//
// Trailing bytes are rejected rather than ignored: if two byte strings could
// decode to one envelope, the hash would no longer identify it.
func Decode(b []byte) (Envelope, error) {
	vals, err := envelopeArgs.Unpack(b)
	if err != nil {
		return Envelope{}, fmt.Errorf("decoding envelope: %w", err)
	}
	if len(vals) != 1 {
		return Envelope{}, errors.New("envelope decoded to more than one value")
	}
	raw, ok := abi.ConvertType(vals[0], new(abiEnvelope)).(*abiEnvelope)
	if !ok || raw == nil {
		return Envelope{}, errors.New("envelope did not convert to the expected shape")
	}
	out := Envelope{
		Version:            raw.Version,
		WalletID:           raw.WalletID,
		SourceID:           raw.SourceID,
		AccountIndex:       raw.AccountIndex,
		SequencePosition:   raw.SequencePosition,
		EligibleGeneration: raw.EligibleGeneration,
		InstructionType:    raw.InstructionType,
		PaymentCount:       raw.PaymentCount,
		AnchorIndex:        raw.AnchorIndex,
		Nonce:              raw.Nonce,
		Attempt:            raw.Attempt,
		RawUnsignedTx:      raw.RawUnsignedTx,
		ProposerAddress:    raw.ProposerAddress,
		Escrow:             csp.Escrow(raw.Escrow),
		ParentXpubs:        raw.ParentXpubs,
		Threshold:          raw.Threshold,
	}
	out.Inputs = make([]csp.Input, len(raw.Inputs))
	for i, in := range raw.Inputs {
		out.Inputs[i] = csp.Input(in)
	}
	// Re-encoding and comparing is the cheapest exact check that the input
	// carried no trailing bytes and no non-canonical padding.
	round, err := out.Encode()
	if err != nil {
		return Envelope{}, err
	}
	if len(round) != len(b) {
		return Envelope{}, fmt.Errorf("envelope is not canonical: %d bytes in, %d re-encoded", len(b), len(round))
	}
	for i := range round {
		if round[i] != b[i] {
			return Envelope{}, errors.New("envelope is not canonical: byte mismatch on re-encode")
		}
	}
	return out, nil
}

// SplitPackage separates stored proposal bytes into the envelope and the
// proposer's signature over it.
//
// A package is the envelope followed by a fixed-width signature, so it splits
// without a length prefix. The bare-envelope form still decodes, with a nil
// signature; callers that must not accept an unsigned proposal check for that.
func SplitPackage(raw []byte) (Envelope, []byte, error) {
	if len(raw) > csp.ProposerSigLen {
		if env, err := Decode(raw[:len(raw)-csp.ProposerSigLen]); err == nil {
			return env, raw[len(raw)-csp.ProposerSigLen:], nil
		}
	}
	env, err := Decode(raw)
	return env, nil, err
}

// BindPackage checks that proposal bytes are the ones the instruction decided
// on, and returns the envelope they carry.
//
// It binds the whole package, not only the envelope: the chain finalized
// keccak(envelope ‖ proposerSig), so the proposer's signature is checked too,
// and it is what attributes the proposal to the party paid for it.
func BindPackage(instr csp.Instruction, raw []byte, chainID uint64) (Envelope, error) {
	if got := crypto.Keccak256Hash(raw); got != instr.PackageHash {
		return Envelope{}, fmt.Errorf("package hash %s does not match the finalized package hash %s", got, instr.PackageHash)
	}
	env, sig, err := SplitPackage(raw)
	if err != nil {
		return Envelope{}, fmt.Errorf("decoding the proposal package: %w", err)
	}
	if sig == nil {
		return Envelope{}, errors.New("the proposal package carries no proposer signature")
	}
	h, err := env.Hash(chainID)
	if err != nil {
		return Envelope{}, err
	}
	signer, err := utils.SignatureToSignersAddress(h[:], sig)
	if err != nil {
		return Envelope{}, fmt.Errorf("proposer signature does not recover: %w", err)
	}
	if signer != env.ProposerAddress {
		return Envelope{}, fmt.Errorf("package signed by %s but names %s as its proposer", signer, env.ProposerAddress)
	}
	// The hash match already implies agreement, but a mismatch here means the
	// two were built from different intentions and is worth reporting as such.
	if env.WalletID != instr.WalletID || env.SourceID != instr.SourceID || env.AccountIndex != instr.AccountIndex ||
		env.SequencePosition != instr.SequencePosition || env.Attempt != instr.Attempt {
		return Envelope{}, errors.New("envelope identity does not match the instruction")
	}
	return env, nil
}
