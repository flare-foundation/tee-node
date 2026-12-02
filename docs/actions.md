# Action Processing

## Action Lifecycle

```
Proxy Queue -> Fetch -> Validate -> Route -> Process -> Sign -> Post Response
```

### 1. Fetch

The TEE polls each queue endpoint (`POST /queue/{main|direct|backup}`) with a timeout controlled by `ProxyTimeout` (default 2 s). The response size is bounded by `MaxFetchResponseSize` (default 10 MB) via `io.LimitReader`.

An action's `data.message` is the JSON object of the action itself, embedded as a JSON object rather than as an encoded string: an `instruction.DataFixed` for an instruction, a `DirectInstruction` for a direct action. A message that is not a JSON object is rejected. The object's exact bytes are not preserved: when the TEE forwards an action to an extension, it re-encodes it. Byte strings inside the message, such as `originalMessage`, `additionalFixedMessage` and a direct instruction's `message`, are 0x-prefixed hex.

A poll that fails with a transport timeout is retried up to `QueueFetchRetries` times (default 2), `QueueFetchRetryDelay` (default 300 ms) apart. Only timeouts are retried; any other error — and a timeout that persists through the retries — surfaces immediately on the normal error path (error log, delivery-failure result posted to the proxy). Retrying a fetch is safe: the proxy requeues an action whose delivery provably failed, and the node never processes a response it did not fully read.

### 2. Validate (CheckAndAdapt)

Before routing, every action is validated:

- If `AdditionalVariableMessages` is empty, it is initialized to match the number of signatures
- Array alignment is enforced: `len(Timestamps) == len(AdditionalVariableMessages) == len(Signatures)`
- Total variable message size must not exceed `MaxVariableMessageSize` (default 1 MB)

### 3. Route

The OpType and OpCommand are extracted from the action message (first two JSON fields). The router looks up a registered processor for the `(OpType, OpCommand)` pair. If none exists, the behavior depends on the operating mode: in base mode the action is rejected, while in extension mode it is forwarded to the extension service via the default direct or instruction processor. Actions with an `F_`-prefixed OpType are never forwarded; without a registered processor they are rejected in both modes.

### 4. Process

#### Direct Actions

Direct actions are parsed and passed directly to their handler. No signing-policy validation is performed by the pipeline. Message size is bounded by `MaxActionSize` (default 10 MB).

Some direct handlers enforce their own authorization. In particular, `F_GOVERNANCE` / `SET_MACHINE_PATH_LIST` requires at least the configured threshold of *distinct* governance-signer signatures over the chain-bound machine-path-list hash, with a strictly increasing nonce, before it updates the node's machine-path list. See [Security](security.md#governance--machine-path-authorization).

#### Instruction Actions

Instructions go through preprocessing before reaching the handler:

1. **Parse** - Message decoded as `instruction.DataFixed`, bounded by `MaxInstructionSize` (default 100 KB)
2. **Policy lookup** - Signing policy for the instruction's `RewardEpochID`
3. **Policy validity** - Referenced policy must not be more than one epoch behind active
4. **Instruction validation**:
    - TEE ID must match
    - Instruction ID must match Action ID
    - OpType/OpCommand must be a valid pair
    - Fixed and variable message sizes checked against per-command constraints
5. **Signature extraction** - Each signature recovered to a signer address; double signing rejected
6. **Threshold checks**:
    - Cosigner threshold met
    - Data provider weight strictly exceeds the signing policy's `threshold`; an FDC2 `PROVE` request with a non-zero `ThresholdBIPS` overrides that with `floor(totalWeight * ThresholdBIPS / 10000)`
    - All signers must be either cosigners or registered data providers
7. **Replay check** - The instruction ID is recorded with the submission tag; an instruction is accepted once at `threshold` and then once at `end`, and any other tag is rejected. See [Instruction Replay](#instruction-replay).

### 5. Sign Result

The action result is signed with the TEE's private key over the domain-separated preimage `signing.Payload{TEE_ACTION_RESULT, chainID, ActionResult.Hash()}.Hash()` (see [Cryptography](cryptography.md#domain-separated-signed-payloads)); the proxy must recover against the same preimage. The signed response is posted to `{proxyURL}/result`. In JSON the result's `data` is base64, unlike its other byte strings, which are 0x-prefixed hex; `ActionResult.Hash()` covers the decoded bytes. (Because signing now requires the chain ID, `CHAIN_ID` must be configured — see [Security](security.md).)

### 6. Error Handling

- Validation failures return status `0` with an error log
- A repeated instruction action returns status `254` (see [Instruction Replay](#instruction-replay))
- Processing errors return status `0`
- Successful Threshold returns status `1` (immediate) or `2` (deferred)
- Successful End returns status `1` with rewarding data
- Panics in queue processing are recovered; the queue continues

## Instruction Replay

A node processes each instruction ID once with the `threshold` tag and then once with the `end` tag. A repeated action is rejected with status `254` (`types.StatusDuplicate`), which is not final: the first action's result, including the delayed results of an XRP payment, stays the result for that ID and tag, and a proxy must not let a `254` replace it. An `end` for an instruction the node has not accepted at `threshold` is rejected with status `0`. The ID is recorded once the instruction passes the checks above, before its handler runs, and stays recorded whatever the outcome of processing, so a failed instruction is not retried under the same ID and tag. An action that fails the checks, for example one without enough signatures, does not use up the ID.

The records live in memory, grouped by the instruction's `RewardEpochID`. Only instructions of the active epoch and the one before it are accepted (see step 3), so when a new signing policy becomes active, the records of its epoch are started and those of older epochs are dropped. An ID is matched against both retained epochs, so presenting it with the other epoch does not get it accepted again. Each record maps the 32-byte ID to a bool: `false` once the instruction is accepted at `threshold`, `true` once it is also accepted at `end`. A record takes about 52-84 bytes of memory with the map's overhead.

## Per-Command Size Constraints

| OpCommand              | Original Message | Additional Fixed | Variable (each)  |
| ---------------------- | ---------------- | ---------------- | ---------------- |
| KeyDataProviderRestore | 50 KB            | 100 KB           | 1 MB             |
| Pay, Reissue           | 50 KB            | 100 KB           | 0 (none allowed) |
| TEEAttestation         | 50 KB            | 100 KB           | 0                |
| KeyGenerate, KeyDelete | 50 KB            | 100 KB           | 0                |
| Prove (FDC)            | 50 KB            | 100 KB           | 50 KB            |
| KeyDirectBackup, KeyDirectRestore | 50 KB | 100 KB        | 50 KB            |
| Default                | 50 KB            | 100 KB           | 50 KB            |

## Rewarding Data

At the End phase, the TEE produces rewarding data containing:

- A vote hash computed over all signatures, variable messages, and timestamps (must be in increasing order)
- The instruction hash
- The TEE's signature over the vote hash, taken over `signing.Payload{TEE_VOTE_HASH, chainID, voteHash}.Hash()` (the stored `voteHash` field remains the bare hash; only the signed preimage is domain-separated)
- All original signatures and variable message hashes

This data enables on-chain verification and reward distribution.
