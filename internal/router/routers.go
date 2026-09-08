package router

import (
	"github.com/flare-foundation/fcc-node/internal/policy"
	"github.com/flare-foundation/fcc-node/internal/processors/direct"
	"github.com/flare-foundation/fcc-node/internal/processors/direct/getutils"
	"github.com/flare-foundation/fcc-node/internal/processors/direct/policyutils"
	"github.com/flare-foundation/fcc-node/internal/processors/instructions"
	"github.com/flare-foundation/fcc-node/internal/processors/instructions/fdcutils"
	"github.com/flare-foundation/fcc-node/internal/processors/instructions/regutils"
	"github.com/flare-foundation/fcc-node/internal/processors/instructions/signutils"
	"github.com/flare-foundation/fcc-node/internal/processors/instructions/vrfutils"
	"github.com/flare-foundation/fcc-node/internal/processors/instructions/walletutils"
	"github.com/flare-foundation/fcc-node/internal/settings"
	"github.com/flare-foundation/fcc-node/internal/wallets"
	"github.com/flare-foundation/go-flare-common/pkg/tee/op"

	pnode "github.com/flare-foundation/fcc-node/internal/node"
)

// NewPMWRouter wires direct and instruction processors for the Protocol Managed
// Wallet service, without the extension defaults.
func NewPMWRouter(teeNode *pnode.Node, wStorage *wallets.Storage, pStorage *policy.Storage, proxyURL *settings.ProxyURLMutex) Router {
	r := New(proxyURL)

	gp := getutils.NewProcessor(teeNode, pStorage, wStorage)
	r.RegisterDirectProcessor(op.Get, op.KeyInfo, gp.KeysInfo)
	r.RegisterDirectProcessor(op.Get, op.KeyProof, gp.KeysProof)
	r.RegisterDirectProcessor(op.Get, op.TEEInfo, gp.TEEInfo)
	r.RegisterDirectProcessor(op.Get, op.TEEBackup, gp.TEEBackup)

	pp := policyutils.NewProcessor(teeNode, pStorage)
	r.RegisterDirectProcessor(op.Policy, op.InitializePolicy, pp.InitializePolicy)
	r.RegisterDirectProcessor(op.Policy, op.UpdatePolicy, pp.UpdatePolicy)
	r.RegisterDirectProcessor(op.Governance, op.SetMachinePathList, pp.SetMachinePathList)

	wp := walletutils.NewProcessor(teeNode, pStorage, wStorage)

	r.RegisterInstructionProcessor(op.Wallet, op.KeyGenerate, instructions.NewProcessor(wp.KeyGenerate, teeNode, pStorage, true))
	r.RegisterInstructionProcessor(op.Wallet, op.KeyDelete, instructions.NewProcessor(wp.KeyDelete, teeNode, pStorage, true))
	r.RegisterInstructionProcessor(op.Wallet, op.KeyDataProviderRestore, instructions.NewProcessor(wp.KeyDataProviderRestore, teeNode, pStorage, true))
	r.RegisterInstructionProcessor(op.Wallet, op.KeyDirectBackup, instructions.NewProcessor(wp.KeyDirectBackup, teeNode, pStorage, true))
	r.RegisterInstructionProcessor(op.Wallet, op.KeyDirectRestore, instructions.NewProcessor(wp.KeyDirectRestore, teeNode, pStorage, true))

	rp := regutils.NewProcessor(teeNode, pStorage)
	r.RegisterInstructionProcessor(op.Reg, op.TEEAttestation, instructions.NewProcessor(rp.TEEAttestation, teeNode, pStorage, true))

	ftp := fdcutils.NewProcessor(teeNode)
	r.RegisterInstructionProcessor(op.FDC2, op.Prove, instructions.NewProcessor(ftp.Prove, teeNode, pStorage, true))

	sp := signutils.NewProcessor(teeNode, wStorage, proxyURL)
	r.RegisterInstructionProcessor(op.XRP, op.Pay, instructions.NewProcessor(sp.SignXRPLPayment, teeNode, pStorage, false))
	r.RegisterInstructionProcessor(op.XRP, op.Reissue, instructions.NewProcessor(sp.SignXRPLPayment, teeNode, pStorage, false))
	// Bitcoin arrives on the same route: the CSP channel dispatches through the
	// diamond, so a settled batch reaches the machine as an ordinary
	// TeeInstructionsSent with opType F_BTC.
	r.RegisterInstructionProcessor(op.BTC, op.Pay, instructions.NewProcessor(sp.SignBTCPayment, teeNode, pStorage, false))
	r.RegisterInstructionProcessor(op.BTC, op.Reissue, instructions.NewProcessor(sp.SignBTCPayment, teeNode, pStorage, false))
	// THE SAME SIGNER, and that is the point. An escrow create, an escrow
	// reclaim and a consolidation are ordinary batches to a machine: the same
	// anchor in, anchor out, nonce OP_RETURN shape, over the same BIP-143
	// sighash. `SignBTCPayment` already reads the envelope's per-input
	// `isEscrow` flag and rebuilds the HTLC's timeout branch for a reclaim, so
	// what was missing was only permission to be asked.
	r.RegisterInstructionProcessor(op.BTC, op.EscrowCreate, instructions.NewProcessor(sp.SignBTCPayment, teeNode, pStorage, false))
	r.RegisterInstructionProcessor(op.BTC, op.EscrowReclaim, instructions.NewProcessor(sp.SignBTCPayment, teeNode, pStorage, false))
	r.RegisterInstructionProcessor(op.BTC, op.Consolidate, instructions.NewProcessor(sp.SignBTCPayment, teeNode, pStorage, false))
	// Provisions the wallet's multisig binding. Separate from KEY_GENERATE
	// because the full xpub set does not exist until every key is confirmed.
	r.RegisterInstructionProcessor(op.BTC, op.KeyBinding, instructions.NewProcessor(sp.ProvisionBTCBinding, teeNode, pStorage, true))

	vp := vrfutils.NewProcessor(teeNode, wStorage)
	r.RegisterInstructionProcessor(op.Wallet, op.VRF, instructions.NewProcessor(vp.ProveRandomness, teeNode, pStorage, true))

	return r
}

// NewForwardRouter assembles a router that manages base actions and
// forwards remaining actions to the external extension service.
func NewForwardRouter(teeNode *pnode.Node, wStorage *wallets.Storage, pStorage *policy.Storage, extensionPort int, proxyURL *settings.ProxyURLMutex) Router {
	r := New(proxyURL)

	gp := getutils.NewProcessor(teeNode, pStorage, wStorage)
	r.RegisterDirectProcessor(op.Get, op.KeyInfo, gp.KeysInfo)
	r.RegisterDirectProcessor(op.Get, op.KeyProof, gp.KeysProof)
	r.RegisterDirectProcessor(op.Get, op.TEEInfo, gp.TEEInfo)
	r.RegisterDirectProcessor(op.Get, op.TEEBackup, gp.TEEBackup)

	pp := policyutils.NewProcessor(teeNode, pStorage)
	r.RegisterDirectProcessor(op.Policy, op.InitializePolicy, pp.InitializePolicy)
	r.RegisterDirectProcessor(op.Policy, op.UpdatePolicy, pp.UpdatePolicy)
	r.RegisterDirectProcessor(op.Governance, op.SetMachinePathList, pp.SetMachinePathList)

	wp := walletutils.NewProcessor(teeNode, pStorage, wStorage)
	r.RegisterInstructionProcessor(op.Wallet, op.KeyGenerate, instructions.NewProcessor(wp.KeyGenerate, teeNode, pStorage, true))
	r.RegisterInstructionProcessor(op.Wallet, op.KeyDelete, instructions.NewProcessor(wp.KeyDelete, teeNode, pStorage, true))
	r.RegisterInstructionProcessor(op.Wallet, op.KeyDataProviderRestore, instructions.NewProcessor(wp.KeyDataProviderRestore, teeNode, pStorage, true))
	r.RegisterInstructionProcessor(op.Wallet, op.KeyDirectBackup, instructions.NewProcessor(wp.KeyDirectBackup, teeNode, pStorage, true))
	r.RegisterInstructionProcessor(op.Wallet, op.KeyDirectRestore, instructions.NewProcessor(wp.KeyDirectRestore, teeNode, pStorage, true))

	rp := regutils.NewProcessor(teeNode, pStorage)
	r.RegisterInstructionProcessor(op.Reg, op.TEEAttestation, instructions.NewProcessor(rp.TEEAttestation, teeNode, pStorage, true))

	defInst := instructions.NewDefaultProcessor(extensionPort, pStorage, teeNode)
	r.RegisterDefaultInstruction(defInst)

	defDirect := direct.NewDefaultProcessor(extensionPort)
	r.RegisterDefaultDirect(defDirect)

	return r
}
