# Changelog

All notable changes to `zk-airdrop` (reference 3-tx Merkle-allowlist
airdrop dApp) will be documented here.

## [0.1.0] — 2026-05-11

Initial public release. Reference dApp showing the 3-tx ZK-gated
claim pattern over `halo2-solana-verifier-program::STAGE3`. Status:
alpha, devnet-live, not externally audited.

### Program: zk-airdrop

- `INIT` — authority allocates `airdrop_pda` (self-allocation via
  `invoke_signed(system::create_account, &[seeds, bump])`), sets
  merkle_root + per-leaf reward, deposits funding.
- `CLAIM` — CPIs `verifier-program::STAGE3` (~230 k CU), then
  validates `Stage2Output.instance_hash == keccak(leaf_hash ||
  merkle_root || nonce)`, then transfers the reward and marks the
  claim PDA.

The 3-tx pattern is required because the allowlist Merkle inclusion
circuit verifies at ~1.5 M CU end-to-end — a 2-tx CLAIM (which would
CPI STAGE2) blew the 1.4 M cap. STAGE3 is the lightweight pairing
finalization (~230 k CU); the heavy SHPLONK / transcript work is
already done by STAGE1 + STAGE2A.

### Circuit: allowlist-merkle

16-leaf Merkle inclusion circuit with demo hash
`h(a, b) = a² + ab + b² + a + b`. **Not** cryptographically secure —
production airdrops should swap to Poseidon. The circuit/wire
structure is hash-agnostic; the swap is local.

### Devnet deployment

- `zk-airdrop` deployed at
  `84YFFULqArzPssfemyLms9wrrUJEtynsPGREiGiedYHy`.
- Demo airdrop PDA: `FBQAi8wj…`.
- See `docs-site/index.html` for live STAGE1 / STAGE2A / CLAIM /
  CLOSE_STAGE transaction hashes plus rejected double-claim
  (`Custom 0x503`).

### Client: zk-airdrop-cli

CLI driver under `clients/zk-airdrop-cli/` covering:

- `init` — create airdrop_pda with merkle_root + reward + funding.
- `claim` — full 3-tx ladder (STAGE1 → STAGE2A → CLAIM-with-STAGE3-CPI).
- `close` — calls `verifier-program::CLOSE_STAGE` to drain
  stage1_state + stage2_state PDAs (~0.087 SOL reclaim per claim).

### Known gaps

- Demo hash, not Poseidon. Swap before any real-world use.
- Proof generation is host-only (CLI runs the halo2 prover locally).
  Browser proof gen via halo2-WASM works but is ~10–15 s per claim;
  server-side proof gen is the production pattern.
- Reward amount per leaf is fixed at init; no per-leaf weights.

[0.1.0]: https://github.com/nzengi/zk-airdrop/releases/tag/v0.1.0
