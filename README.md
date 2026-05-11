# zk-airdrop

Sol-0z Protocol's first downstream dApp: a **Merkle-allowlist ZK-gated
SOL airdrop**. Holders of any leaf in a known tree can claim their
reward without revealing **which** leaf they own. Built on
[`halo2-solana-verifier`](../halo2-solana-verifier/) and
[`halo2-solana-verifier-program`](../halo2-solana-verifier-program/)
via the v2.1 `VERIFY_FROM_PDA` instruction (PDA-based VK lookup).

## What it proves

Public inputs (2 × Fr):
- `leaf_hash`     — `h(claimer_pubkey)` for the claiming wallet
- `merkle_root`   — fixed at airdrop init time

The circuit proves: *"there exists a path from `leaf_hash` to
`merkle_root` of length `TREE_DEPTH` in a Merkle tree under hash `h`."*

Hash for MVP: `h(a, b) = a² + a·b + b² + a + b` (low-degree, fits
`cs_degree = 5`). **Not cryptographically secure.** Production
deployments should swap for Poseidon — the circuit / wire structure is
hash-agnostic.

Tree depth `D = 4` (≤ 16 leaves) in MVP. Production: bump to 20+.

## Repo layout

```
circuits/
  allowlist-merkle/      halo2 circuit + prover + gen-allowlist-proof binary

programs/
  zk-airdrop/             Solana BPF program (solana-program, not Pinocchio):
                            INIT_AIRDROP / CLAIM
                            CPI's verifier-program::VERIFY_FROM_PDA

clients/
  zk-airdrop-cli/         (TODO Phase 3) CLI: build tree, generate proof,
                          submit claim tx
```

## Status

- ✓ **Phase 1**: circuit verifies end-to-end host-side. positive verify +
  tampered-proof reject + substituted-leaf reject.
- ✓ **Phase 2**: program compiled host + BPF clean. 4 unit tests on
  `AirdropState` (de)serialization.
- ✓ **Phase 3a (deprecated)**: 1-tx CLAIM via `VERIFY_FROM_PDA` —
  Mollusk e2e passed but CLAIM tx = 1.65 M CU > Solana's 1.4 M cap.
  halo2 baseline verify (~1.5 M) makes 1-tx CLAIM impractical.
- ✓ **Phase 3b**: rebuilt around 3-tx CLAIM (STAGE1 + STAGE2A + CLAIM
  CPI STAGE3). Every stage fits cap with comfortable slack.
- ✓ **Phase 3c (CLI)**: `zk-airdrop-cli init` + `claim` subcommands
  drive the full devnet flow.
- ✓ **Phase 3d (devnet demo) — LANDED**.

## On-chain devnet evidence

zk-airdrop program: [`84YFFULqArzPssfemyLms9wrrUJEtynsPGREiGiedYHy`](https://explorer.solana.com/address/84YFFULqArzPssfemyLms9wrrUJEtynsPGREiGiedYHy?cluster=devnet)
(deploy tx [`4LTsKH9B…E9NZ`](https://explorer.solana.com/tx/4LTsKH9Bn6L4ssSLhBdRd74u7PzLrX7WSGVaduMV6SzRxttPec9X345b49ji3bBdC8X5bNfvtAWnna44GasqE9NZ?cluster=devnet)).

Airdrop config PDA: [`FBQAi8wj4qX3Gy8D5opXhs7ZrrLU3ML2XKUXqdi5XedB`](https://explorer.solana.com/address/FBQAi8wj4qX3Gy8D5opXhs7ZrrLU3ML2XKUXqdi5XedB?cluster=devnet)
(16-leaf demo tree, 0.05 SOL/claim, 0.8 SOL treasury).
INIT tx: [`Nxex4aKe…1xKzA`](https://explorer.solana.com/tx/Nxex4aKeFAdKhcoEPv3MrkcckPAnDPcj5H1JuKqJXNbErqHGRQ6BrS7PR4j5wR1TWEbf5q12xG7xjrJq6i2xKzA?cluster=devnet).

End-to-end CLAIM for leaf 7 — three txs, every stage ≤ 1.4 M cap:

| Tx | Stage | CU | Status |
|---|---|---:|---|
| [`3ExZMxiY…5MVr`](https://explorer.solana.com/tx/3ExZMxiYsfAPwpMRcQ3EsSUjUqCHPnGcfwyKzrdzYHswzzx8bvBq1iXpYMPTFhVYmNeUPafKt3sQbbQFxQyn5MVr?cluster=devnet) | verifier::STAGE1 | 1,141,668 | Ok |
| [`3a1QX62Z…ahoR`](https://explorer.solana.com/tx/3a1QX62ZJkxHEVHnRyRb2XDTWvaKxxdjEyj3rq6MdcJuR8C9oVqAsJzdozN99gKrtpfJfUgKCyvhiaSaiMRUMBUv?cluster=devnet) | verifier::STAGE2A | 713,281 | Ok |
| [`2MBvVbYh…9pEs`](https://explorer.solana.com/tx/2MBvVbYheFyCa89ZYYvyShJuyPcsmeqgaYssoQ2jdDfgQRAtKBgTGpm98mciu5XwFx4bFBwUNyitrZ1JEoL39pEs?cluster=devnet) | **zk-airdrop::CLAIM** (CPI STAGE3 + transfer + marker) | **256,068** | **Ok** |

claim_marker PDA: [`F9JB5TU5Mr3nk5jcA2PTs86mUP3VUuQ64tGM9Gu7EWcf`](https://explorer.solana.com/address/F9JB5TU5Mr3nk5jcA2PTs86mUP3VUuQ64tGM9Gu7EWcf?cluster=devnet)
(owned by zk-airdrop program, existence = leaf 7 already claimed).

Re-attempting to claim leaf 7 is rejected at the RPC preflight with
`Custom 0x503 ALREADY_CLAIMED` — the program never runs verify again
because the claim_marker PDA collision is detected first.

The verifier never sees the leaf index — only the **leaf hash** (which
the program re-binds via `keccak(leaf_hash || merkle_root) ==
Stage2Output.instance_hash`). 0.05 SOL reward transferred atomically
on proof verification. Devnet CU matches Mollusk to within ~10 k per
stage.

## Architecture

```
   Authority                       Claimer
       |                              |
       v                              v
   INIT_AIRDROP                   CLAIM tx submits proof
   creates airdrop PDA            (proof bytes generated off-chain
   stores merkle_root +            from leaf + merkle_path)
   (vk_authority, vk_id) +              |
   kzg_vk + reward_lams +               v
   max_claims                     zk-airdrop program:
                                    1. derive claim_marker PDA
                                    2. CPI verifier-program
                                       (VERIFY_FROM_PDA)
                                    3. on Ok: create claim_marker,
                                       transfer reward, rem--
                                    4. on Err: revert
```

`(vk_authority, vk_id)` points at a frozen [`vk-registry`](../halo2-solana-verifier-program/programs/vk-registry/)
PDA holding the circuit's compiled VK bytes. Apps configure trust per
`(authority, vk_id)` pair; the verifier program checks the PDA's frozen
magic before reading.

## Quick start

```bash
# Phase 1: generate proof + run host-side verifier
cargo run -p allowlist-merkle-circuit --bin gen-allowlist-proof

# Phase 2: build BPF + unit tests
cargo test -p zk-airdrop-program
cargo build-sbf --manifest-path programs/zk-airdrop/Cargo.toml --features bpf-entrypoint
```

## License

MIT OR Apache-2.0. See `LICENSE-MIT` and `LICENSE-APACHE`.
