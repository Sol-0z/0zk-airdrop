//! zk-airdrop-cli — devnet driver for Phase 3 of the zk-airdrop dApp.
//!
//! Two subcommands:
//!
//!   zk-airdrop-cli init  --reward <lamports> --airdrop-id <u32>
//!                        --max-claims <u32>
//!                        --zk-airdrop-program <addr>
//!     authority creates an airdrop_pda PDA, locks treasury, writes the
//!     hard-coded 16-leaf demo tree's root + KZG params. The tree is
//!     deterministic: leaves[i] = demo_hash(0x42, i).
//!
//!   zk-airdrop-cli claim --leaf-index <u32> --airdrop-id <u32>
//!                        --authority <pubkey>
//!                        --zk-airdrop-program <addr>
//!     claimer:
//!       (a) generates a halo2 allowlist-merkle proof for `leaf-index`
//!           against the 16-leaf demo tree's root,
//!       (b) creates + chunked-LOADs the verifier's GLDN0001 data account,
//!       (c) creates stage1_state + stage2_state accounts,
//!       (d) submits verifier::STAGE1 (writes Stage1Output PDA),
//!       (e) submits verifier::STAGE2A (writes Stage2Output PDA),
//!       (f) submits zk-airdrop::CLAIM (CPI's verifier::STAGE3 + transfers
//!           reward + creates claim_marker PDA).

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use solana_client::rpc_client::RpcClient;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_program::pubkey::Pubkey;
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    signature::{read_keypair_file, Keypair, Signer},
    transaction::Transaction,
};
use solana_system_interface::instruction as system_instruction;

use halo2curves::bn256::Fr;
use halo2curves::ff::PrimeField;

use allowlist_merkle_circuit::{
    build_tree, demo_hash, generate_test_vector, merkle_path, TREE_DEPTH,
};
use halo2_solana_verifier::field::fr_to_bytes_be;

// ── Devnet endpoints + program IDs ────────────────────────────────────────
// Sol-0z v2.1.1 verifier (added CLOSE_STAGE_TAG, deployed 2026-05-11).
// Previous version (pre-CLOSE_STAGE) at KvBa8qgb…SK8N is orphaned: the
// upgrade keypair was lost when solana-poc was removed, so we redeployed.
const VERIFIER_PROGRAM_ID_STR: &str = "7aZ2ssMeKM3Cj5mZbekmKoRbVgC7t937z9ESCk9byFmU";
const DEVNET_URL:    &str = "https://api.devnet.solana.com";
const KEYPAIR_PATH:  &str = "/home/nzengi/.config/solana/id.json";

// ── Tag bytes ─────────────────────────────────────────────────────────────
const LOAD_TAG:    u8 = 0x01;
const STAGE1_TAG:  u8 = 0x02;
const STAGE2A_TAG: u8 = 0x04;
// STAGE3_TAG (0x05) — only ever CPI'd by zk-airdrop::CLAIM.
const CLOSE_STAGE_TAG: u8 = 0x07;

const ZK_AIRDROP_INIT_TAG:  u8 = 0x00;
const ZK_AIRDROP_CLAIM_TAG: u8 = 0x01;

// ── PDA + state sizes ─────────────────────────────────────────────────────
const STAGE1_STATE_BYTES: usize = 4096;
const STAGE2_STATE_BYTES: usize = 8192;
const AIRDROP_STATE_SIZE: usize = 448;
const PROOF_K: u32 = 4;
const PROOF_SEED: [u8; 32] = [0xA5; 32];

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_help();
        anyhow::bail!("missing subcommand");
    }
    match args[1].as_str() {
        "init"  => cmd_init(&args[2..]),
        "claim" => cmd_claim(&args[2..]),
        "close" => cmd_close(&args[2..]),
        "help" | "--help" | "-h" => { print_help(); Ok(()) }
        other => { print_help(); anyhow::bail!("unknown subcommand: {other}") }
    }
}

fn print_help() {
    eprintln!("zk-airdrop-cli — Phase 3 devnet driver");
    eprintln!();
    eprintln!("Subcommands:");
    eprintln!("  init   --reward <lamports> --airdrop-id <u32> --max-claims <u32>");
    eprintln!("         --zk-airdrop-program <addr>");
    eprintln!("  claim  --leaf-index <u32> --airdrop-id <u32> --authority <pubkey>");
    eprintln!("         --zk-airdrop-program <addr>");
    eprintln!("  close  --stage1 <pubkey> [--stage2 <pubkey>]");
    eprintln!("         (reclaims ~0.085 SOL rent from stage_state accounts created during claim)");
    eprintln!();
    eprintln!("Devnet: {DEVNET_URL}");
    eprintln!("Verifier program: {VERIFIER_PROGRAM_ID_STR}");
}

fn parse_named<T: std::str::FromStr>(args: &[String], name: &str) -> Option<T> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1)?.parse().ok()
}
fn parse_named_str(args: &[String], name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).cloned()
}
fn zk_airdrop_program_id(args: &[String]) -> Result<Pubkey> {
    let s = parse_named_str(args, "--zk-airdrop-program")
        .ok_or_else(|| anyhow::anyhow!("missing --zk-airdrop-program <addr>"))?;
    s.parse().map_err(|_| anyhow::anyhow!("invalid zk-airdrop program address"))
}
fn rpc_and_payer() -> Result<(RpcClient, Keypair)> {
    let kp = read_keypair_file(KEYPAIR_PATH)
        .map_err(|e| anyhow::anyhow!("read keypair {KEYPAIR_PATH}: {e:?}"))?;
    let client = RpcClient::new(DEVNET_URL.to_string());
    Ok((client, kp))
}

fn ark_fr(t: &Fr) -> ark_bn254::Fr {
    let mut le = t.to_repr();
    le.as_mut().reverse();
    let mut be = [0u8; 32];
    be.copy_from_slice(le.as_ref());
    halo2_solana_verifier::field::fr_from_bytes_be(&be).expect("canonical Fr")
}

/// Deterministic 16-leaf demo tree — same construction as the e2e test.
fn demo_tree() -> (Fr, Vec<Vec<Fr>>, Vec<Fr>) {
    let leaves: Vec<Fr> = (0..(1 << TREE_DEPTH))
        .map(|i| demo_hash(Fr::from(0x42u64), Fr::from(i as u64)))
        .collect();
    let (root, layers) = build_tree(&leaves);
    (root, layers, leaves)
}

fn airdrop_pda(program_id: &Pubkey, authority: &Pubkey, airdrop_id: u32) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[b"airdrop", authority.as_ref(), &airdrop_id.to_le_bytes()],
        program_id,
    )
}
fn claim_marker_pda(program_id: &Pubkey, airdrop_pda_addr: &Pubkey, leaf_hash: &[u8; 32])
    -> (Pubkey, u8)
{
    Pubkey::find_program_address(
        &[b"claim", airdrop_pda_addr.as_ref(), leaf_hash],
        program_id,
    )
}

// ---------------------------------------------------------------------------
// init — authority creates an airdrop_pda and locks reward * max_claims SOL.
// ---------------------------------------------------------------------------

fn cmd_init(args: &[String]) -> Result<()> {
    let reward: u64 = parse_named(args, "--reward")
        .ok_or_else(|| anyhow::anyhow!("missing --reward <lamports>"))?;
    let airdrop_id: u32 = parse_named(args, "--airdrop-id")
        .ok_or_else(|| anyhow::anyhow!("missing --airdrop-id <u32>"))?;
    let max_claims: u32 = parse_named(args, "--max-claims").unwrap_or(16);
    let program_id = zk_airdrop_program_id(args)?;

    let (client, authority) = rpc_and_payer()?;
    let authority_pk = authority.pubkey();
    let balance = client.get_balance(&authority_pk)?;

    let (pda_addr, _bump) = airdrop_pda(&program_id, &authority_pk, airdrop_id);

    eprintln!("[init] authority      = {authority_pk}");
    eprintln!("[init] balance        = {balance} lamports");
    eprintln!("[init] airdrop_id     = {airdrop_id}");
    eprintln!("[init] reward         = {reward} lamports each");
    eprintln!("[init] max_claims     = {max_claims}");
    eprintln!("[init] treasury locks = {} lamports total",
              reward as u128 * max_claims as u128);
    eprintln!("[init] airdrop_pda    = {pda_addr}");

    // Demo tree root.
    let (root, _layers, leaves) = demo_tree();
    let merkle_root_be: [u8; 32] = fr_to_bytes_be(&ark_fr(&root));
    eprintln!("[init] merkle_root    = 0x{}", hex::encode(merkle_root_be));

    // We need a kzg_vk to bake into the airdrop_pda state (so STAGE3 can
    // use it). Use `generate_test_vector` with claim_index=0 — only the
    // KZG fields matter here; the proof itself is discarded.
    eprintln!("[init] deriving KZG params from demo proof (k={PROOF_K})…");
    let v = generate_test_vector(PROOF_K, PROOF_SEED, 0, &leaves)?;

    // INIT_AIRDROP instruction data (404 bytes after the tag):
    let mut data = Vec::with_capacity(1 + 404);
    data.push(ZK_AIRDROP_INIT_TAG);
    data.extend_from_slice(&airdrop_id.to_le_bytes());
    data.extend_from_slice(&merkle_root_be);
    data.extend_from_slice(&[0u8; 32]); // vk_authority (unused in 3-tx path)
    data.extend_from_slice(&0u32.to_le_bytes()); // vk_id (unused)
    data.extend_from_slice(&v.kzg_vk.g1_one.0);
    data.extend_from_slice(&v.kzg_vk.g2_one.0);
    data.extend_from_slice(&v.kzg_vk.g2_tau.0);
    data.extend_from_slice(&reward.to_le_bytes());
    data.extend_from_slice(&max_claims.to_le_bytes());
    assert_eq!(data.len(), 1 + 404, "INIT_AIRDROP data size mismatch");

    let sys_pk: Pubkey = solana_system_interface::program::id();
    let init_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pda_addr, false),      // airdrop_pda (w; self-allocated by program)
            AccountMeta::new(authority_pk, true),   // authority (signer + funder)
            AccountMeta::new_readonly(sys_pk, false),// system_program
        ],
        data,
    };

    let cb_limit = ComputeBudgetInstruction::set_compute_unit_limit(200_000);
    let blockhash = client.get_latest_blockhash()?;
    let tx = Transaction::new_signed_with_payer(
        &[cb_limit, init_ix],
        Some(&authority_pk),
        &[&authority],
        blockhash,
    );
    let sig = client.send_and_confirm_transaction(&tx)
        .context("INIT_AIRDROP tx (self-allocates airdrop_pda)")?;
    eprintln!();
    eprintln!("[init] ✓ airdrop created — sig: {sig}");
    eprintln!("       https://explorer.solana.com/tx/{sig}?cluster=devnet");
    eprintln!();
    eprintln!("Next step: claim a leaf with:");
    eprintln!("  zk-airdrop-cli claim --leaf-index <i> --airdrop-id {airdrop_id} \\");
    eprintln!("                       --authority {authority_pk} \\");
    eprintln!("                       --zk-airdrop-program {program_id}");
    Ok(())
}

// ---------------------------------------------------------------------------
// claim — 3-tx flow: STAGE1, STAGE2A, then zk-airdrop::CLAIM (CPI's STAGE3).
// ---------------------------------------------------------------------------

fn cmd_claim(args: &[String]) -> Result<()> {
    let leaf_index: u32 = parse_named(args, "--leaf-index")
        .ok_or_else(|| anyhow::anyhow!("missing --leaf-index <u32>"))?;
    let airdrop_id: u32 = parse_named(args, "--airdrop-id")
        .ok_or_else(|| anyhow::anyhow!("missing --airdrop-id <u32>"))?;
    let authority_str = parse_named_str(args, "--authority")
        .ok_or_else(|| anyhow::anyhow!("missing --authority <pubkey>"))?;
    let authority: Pubkey = authority_str.parse()
        .map_err(|_| anyhow::anyhow!("invalid --authority pubkey"))?;
    let program_id = zk_airdrop_program_id(args)?;

    let verifier_program: Pubkey = VERIFIER_PROGRAM_ID_STR.parse()?;
    let (client, claimer) = rpc_and_payer()?;
    let claimer_pk = claimer.pubkey();
    let starting_balance = client.get_balance(&claimer_pk)?;

    eprintln!("[claim] claimer       = {claimer_pk}");
    eprintln!("[claim] balance       = {starting_balance} lamports");
    eprintln!("[claim] authority     = {authority}");
    eprintln!("[claim] airdrop_id    = {airdrop_id}");
    eprintln!("[claim] leaf_index    = {leaf_index}");

    let (airdrop_pda_addr, _) = airdrop_pda(&program_id, &authority, airdrop_id);
    eprintln!("[claim] airdrop_pda   = {airdrop_pda_addr}");

    // ── (a) generate halo2 allowlist proof for `leaf_index` ────────────────
    eprintln!("[claim] generating halo2 allowlist proof (k={PROOF_K}, idx={leaf_index})…");
    let (_root, _layers, leaves) = demo_tree();
    let v = generate_test_vector(PROOF_K, PROOF_SEED, leaf_index as usize, &leaves)?;
    eprintln!("[claim]   vk={} B  proof={} B", v.vk_bytes.len(), v.proof_bytes.len());

    let leaf_hash_be: [u8; 32] = fr_to_bytes_be(&ark_fr(&v.leaf_hash));
    let root_be: [u8; 32]      = fr_to_bytes_be(&ark_fr(&v.merkle_root));
    let (claim_marker_addr, _) = claim_marker_pda(&program_id, &airdrop_pda_addr, &leaf_hash_be);
    eprintln!("[claim] claim_marker  = {claim_marker_addr}");

    // ── (b) GLDN0001 payload ──────────────────────────────────────────────
    let mut payload: Vec<u8> = Vec::new();
    payload.extend_from_slice(b"GLDN0001");
    payload.extend_from_slice(&(v.vk_bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(&v.vk_bytes);
    payload.extend_from_slice(&(v.proof_bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(&v.proof_bytes);
    payload.extend_from_slice(&v.kzg_vk.g1_one.0);
    payload.extend_from_slice(&v.kzg_vk.g2_one.0);
    payload.extend_from_slice(&v.kzg_vk.g2_tau.0);
    payload.extend_from_slice(&2u32.to_le_bytes()); // 2 public inputs
    payload.extend_from_slice(&leaf_hash_be);
    payload.extend_from_slice(&root_be);
    let payload_len = payload.len();
    eprintln!("[claim] payload bytes = {payload_len} (GLDN0001)");

    // ── (c) create data account, chunked LOAD ─────────────────────────────
    let data_acct = Keypair::new();
    let rent = client.get_minimum_balance_for_rent_exemption(payload_len)?;
    let blockhash = client.get_latest_blockhash()?;
    let create_ix = system_instruction::create_account(
        &claimer_pk,
        &data_acct.pubkey(),
        rent,
        payload_len as u64,
        &verifier_program,
    );
    let tx = Transaction::new_signed_with_payer(
        &[create_ix], Some(&claimer_pk), &[&claimer, &data_acct], blockhash,
    );
    let sig = client.send_and_confirm_transaction(&tx).context("data account create")?;
    eprintln!("[claim] ✓ data account created — sig {sig}");

    const CHUNK: usize = 900;
    let mut written = 0;
    while written < payload_len {
        let end = (written + CHUNK).min(payload_len);
        let mut data = Vec::with_capacity(5 + (end - written));
        data.push(LOAD_TAG);
        data.extend_from_slice(&(written as u32).to_le_bytes());
        data.extend_from_slice(&payload[written..end]);
        let load_ix = Instruction {
            program_id: verifier_program,
            accounts: vec![AccountMeta::new(data_acct.pubkey(), false)],
            data,
        };
        let blockhash = client.get_latest_blockhash()?;
        let tx = Transaction::new_signed_with_payer(
            &[load_ix], Some(&claimer_pk), &[&claimer], blockhash,
        );
        let sig = client.send_and_confirm_transaction(&tx).context("LOAD")?;
        eprintln!("[claim]   wrote bytes {written}..{end} — sig {sig}");
        written = end;
    }

    // ── (d) create stage1_state + stage2_state accounts ───────────────────
    let stage1_acct = Keypair::new();
    let stage2_acct = Keypair::new();
    eprintln!("[claim] stage1_state  = {}", stage1_acct.pubkey());
    eprintln!("[claim] stage2_state  = {}", stage2_acct.pubkey());
    eprintln!("        (save these — `zk-airdrop-cli close --stage1 ... --stage2 ...`");
    eprintln!("         reclaims ~0.085 SOL rent after the claim settles)");
    let s1_rent = client.get_minimum_balance_for_rent_exemption(STAGE1_STATE_BYTES)?;
    let s2_rent = client.get_minimum_balance_for_rent_exemption(STAGE2_STATE_BYTES)?;
    let blockhash = client.get_latest_blockhash()?;
    let create_s1 = system_instruction::create_account(
        &claimer_pk, &stage1_acct.pubkey(), s1_rent, STAGE1_STATE_BYTES as u64, &verifier_program,
    );
    let create_s2 = system_instruction::create_account(
        &claimer_pk, &stage2_acct.pubkey(), s2_rent, STAGE2_STATE_BYTES as u64, &verifier_program,
    );
    let tx = Transaction::new_signed_with_payer(
        &[create_s1, create_s2],
        Some(&claimer_pk),
        &[&claimer, &stage1_acct, &stage2_acct],
        blockhash,
    );
    let sig = client.send_and_confirm_transaction(&tx).context("stage_state create")?;
    eprintln!("[claim] ✓ stage1/2_state created — sig {sig}");

    // ── (e) STAGE1 tx ─────────────────────────────────────────────────────
    let nonce: u64 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
    let cb_limit = ComputeBudgetInstruction::set_compute_unit_limit(1_400_000);
    let cb_heap  = ComputeBudgetInstruction::request_heap_frame(256 * 1024);

    let mut s1_data = vec![STAGE1_TAG];
    s1_data.extend_from_slice(&nonce.to_le_bytes());
    let s1_ix = Instruction {
        program_id: verifier_program,
        accounts: vec![
            AccountMeta::new_readonly(data_acct.pubkey(), false),
            AccountMeta::new(stage1_acct.pubkey(), false),
            AccountMeta::new(claimer_pk, true),
        ],
        data: s1_data,
    };
    let blockhash = client.get_latest_blockhash()?;
    let tx = Transaction::new_signed_with_payer(
        &[cb_limit.clone(), cb_heap.clone(), s1_ix],
        Some(&claimer_pk), &[&claimer], blockhash,
    );
    let sig1 = client.send_and_confirm_transaction(&tx).context("STAGE1")?;
    eprintln!("[claim] ✓ STAGE1 sig: {sig1}");
    eprintln!("        https://explorer.solana.com/tx/{sig1}?cluster=devnet");

    // ── (f) STAGE2A tx ────────────────────────────────────────────────────
    let mut s2a_data = vec![STAGE2A_TAG];
    s2a_data.extend_from_slice(&nonce.to_le_bytes());
    let s2a_ix = Instruction {
        program_id: verifier_program,
        accounts: vec![
            AccountMeta::new_readonly(data_acct.pubkey(), false),
            AccountMeta::new_readonly(stage1_acct.pubkey(), false),
            AccountMeta::new(stage2_acct.pubkey(), false),
            AccountMeta::new(claimer_pk, true),
        ],
        data: s2a_data,
    };
    let blockhash = client.get_latest_blockhash()?;
    let tx = Transaction::new_signed_with_payer(
        &[cb_limit.clone(), cb_heap.clone(), s2a_ix],
        Some(&claimer_pk), &[&claimer], blockhash,
    );
    let sig2 = client.send_and_confirm_transaction(&tx).context("STAGE2A")?;
    eprintln!("[claim] ✓ STAGE2A sig: {sig2}");
    eprintln!("        https://explorer.solana.com/tx/{sig2}?cluster=devnet");

    // ── (g) zk-airdrop::CLAIM tx (CPIs STAGE3) ────────────────────────────
    let mut claim_data = vec![ZK_AIRDROP_CLAIM_TAG];
    claim_data.extend_from_slice(&leaf_hash_be);
    claim_data.extend_from_slice(&nonce.to_le_bytes());
    let sys_pk: Pubkey = solana_system_interface::program::id();
    let claim_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(airdrop_pda_addr,     false),
            AccountMeta::new(claim_marker_addr,    false),
            AccountMeta::new(claimer_pk,           true),
            AccountMeta::new_readonly(sys_pk,      false),
            AccountMeta::new_readonly(stage2_acct.pubkey(), false),
            AccountMeta::new_readonly(verifier_program, false),
        ],
        data: claim_data,
    };
    let blockhash = client.get_latest_blockhash()?;
    let tx = Transaction::new_signed_with_payer(
        &[cb_limit, cb_heap, claim_ix],
        Some(&claimer_pk), &[&claimer], blockhash,
    );
    let sig3 = client.send_and_confirm_transaction(&tx).context("CLAIM")?;
    eprintln!("[claim] ✓ CLAIM sig: {sig3}");
    eprintln!("        https://explorer.solana.com/tx/{sig3}?cluster=devnet");

    let final_balance = client.get_balance(&claimer_pk)?;
    eprintln!();
    eprintln!("[claim] DONE. Balance: {starting_balance} → {final_balance} lamports");
    eprintln!("[claim] Reward landed atomically with on-chain proof verification.");
    Ok(())
}

// ---------------------------------------------------------------------------
// close — reclaim rent from one or two stage_state accounts created during
// an earlier `claim`. Issues a verifier::CLOSE_STAGE tx per address; the
// program checks the signer matches the payer baked into the stage blob
// and drains its lamports back to us.
// ---------------------------------------------------------------------------

fn cmd_close(args: &[String]) -> Result<()> {
    let stage1_str = parse_named_str(args, "--stage1")
        .ok_or_else(|| anyhow::anyhow!("missing --stage1 <pubkey>"))?;
    let stage1_pk: Pubkey = stage1_str.parse()
        .map_err(|_| anyhow::anyhow!("invalid --stage1 pubkey"))?;
    let stage2_opt: Option<Pubkey> = parse_named_str(args, "--stage2")
        .map(|s| s.parse().map_err(|_| anyhow::anyhow!("invalid --stage2 pubkey")))
        .transpose()?;

    let verifier_program: Pubkey = VERIFIER_PROGRAM_ID_STR.parse()?;
    let (client, signer) = rpc_and_payer()?;
    let signer_pk = signer.pubkey();
    let starting_balance = client.get_balance(&signer_pk)?;

    eprintln!("[close] signer  = {signer_pk}");
    eprintln!("[close] stage1  = {stage1_pk}");
    if let Some(s2) = stage2_opt {
        eprintln!("[close] stage2  = {s2}");
    }
    eprintln!("[close] balance = {starting_balance} lamports");

    // Helper: build + send the CLOSE_STAGE ix for one stage account.
    let mut close_one = |stage_pk: Pubkey, label: &str| -> Result<()> {
        let balance_before = client.get_balance(&stage_pk).unwrap_or(0);
        if balance_before == 0 {
            eprintln!("[close] {label}: account empty, skipping");
            return Ok(());
        }
        let ix = Instruction {
            program_id: verifier_program,
            accounts: vec![
                AccountMeta::new(stage_pk, false),       // stage_state (w)
                AccountMeta::new(signer_pk, true),       // signer (w + s)
            ],
            data: vec![CLOSE_STAGE_TAG],
        };
        let blockhash = client.get_latest_blockhash()?;
        let tx = Transaction::new_signed_with_payer(
            &[ix], Some(&signer_pk), &[&signer], blockhash,
        );
        let sig = client.send_and_confirm_transaction(&tx)
            .with_context(|| format!("CLOSE_STAGE {label}"))?;
        eprintln!("[close] ✓ {label} drained {balance_before} lams — sig {sig}");
        eprintln!("        https://explorer.solana.com/tx/{sig}?cluster=devnet");
        Ok(())
    };

    close_one(stage1_pk, "stage1")?;
    if let Some(s2) = stage2_opt {
        close_one(s2, "stage2")?;
    }

    let final_balance = client.get_balance(&signer_pk)?;
    eprintln!();
    eprintln!("[close] DONE. Balance: {starting_balance} → {final_balance} lamports");
    eprintln!("[close] (net: rent refunds minus 2 × tx fee + signature)");
    Ok(())
}
