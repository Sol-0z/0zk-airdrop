//! End-to-end Mollusk integration test for the 3-tx CLAIM flow.
//!
//! 3-tx pattern (one Mollusk process_instruction per tx, account state
//! threaded forward via resulting_accounts):
//!
//!   tx1  verifier::STAGE1            — writes stage1_state PDA
//!   tx2  verifier::STAGE2A           — reads stage1_state, writes stage2_state PDA
//!   tx3  zk-airdrop::CLAIM           — verifies (leaf_hash, merkle_root) binding,
//!                                       CPI's verifier::STAGE3, transfers reward,
//!                                       creates claim_marker PDA
//!
//! All 3 txs fit comfortably under the 1.4 M cap. The dApp pays the verifier's
//! split-flow cost only once per claimer (stage1+stage2a accounts persist for
//! the CLAIM tx and can be CLOSEd after).

use allowlist_merkle_circuit::{demo_hash, generate_test_vector, TREE_DEPTH};
use halo2curves::bn256::Fr;
use halo2curves::ff::PrimeField;
use halo2_solana_verifier::field::fr_to_bytes_be;
use mollusk_svm::{Mollusk, result::ProgramResult};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

const ZK_AIRDROP_NAME:    &str = "zk_airdrop_program";
const VERIFIER_NAME:      &str = "halo2_solana_verifier_program";
const CLAIM_TAG:          u8   = 0x01;
const STAGE1_TAG:         u8   = 0x02;
const STAGE2A_TAG:        u8   = 0x04;
const AIRDROP_MAGIC:      &[u8; 8] = b"AIRD0001";
const GLDN_MAGIC:         &[u8; 8] = b"GLDN0001";
const AIRDROP_STATE_SIZE: usize = 448;
const STAGE1_STATE_SIZE:  usize = 4096;
const STAGE2_STATE_SIZE:  usize = 8192;
const REWARD_LAMPORTS:    u64 = 100_000_000;
const MAX_CLAIMS:         u32 = 16;

fn ark_fr(t: &Fr) -> ark_bn254::Fr {
    let mut le = t.to_repr();
    le.as_mut().reverse();
    let mut be = [0u8; 32];
    be.copy_from_slice(le.as_ref());
    halo2_solana_verifier::field::fr_from_bytes_be(&be).expect("canonical Fr")
}

fn build_airdrop_state(
    authority:     [u8; 32],
    airdrop_id:    u32,
    merkle_root:   [u8; 32],
    kzg_g1_one:    [u8; 64],
    kzg_g2_one:    [u8; 128],
    kzg_g2_tau:    [u8; 128],
    reward_lams:   u64,
    rem_claims:    u32,
) -> Vec<u8> {
    let mut out = vec![0u8; AIRDROP_STATE_SIZE];
    let mut cur = 0;
    out[cur..cur + 8].copy_from_slice(AIRDROP_MAGIC); cur += 8;
    out[cur..cur + 32].copy_from_slice(&authority); cur += 32;
    out[cur..cur + 4].copy_from_slice(&airdrop_id.to_le_bytes()); cur += 4;
    out[cur..cur + 32].copy_from_slice(&merkle_root); cur += 32;
    out[cur..cur + 32].copy_from_slice(&[0u8; 32]); cur += 32; // vk_authority unused in 3-tx
    out[cur..cur + 4].copy_from_slice(&0u32.to_le_bytes()); cur += 4; // vk_id unused
    out[cur..cur + 64].copy_from_slice(&kzg_g1_one); cur += 64;
    out[cur..cur + 128].copy_from_slice(&kzg_g2_one); cur += 128;
    out[cur..cur + 128].copy_from_slice(&kzg_g2_tau); cur += 128;
    out[cur..cur + 8].copy_from_slice(&reward_lams.to_le_bytes()); cur += 8;
    out[cur..cur + 4].copy_from_slice(&rem_claims.to_le_bytes());
    out
}

/// Build the GLDN0001 data-account payload for verifier::STAGE1.
fn build_gldn_payload(
    vk:     &[u8],
    proof:  &[u8],
    g1_one: &[u8; 64],
    g2_one: &[u8; 128],
    g2_tau: &[u8; 128],
    pis:    &[[u8; 32]],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(GLDN_MAGIC);
    out.extend_from_slice(&(vk.len() as u32).to_le_bytes());
    out.extend_from_slice(vk);
    out.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    out.extend_from_slice(proof);
    out.extend_from_slice(g1_one);
    out.extend_from_slice(g2_one);
    out.extend_from_slice(g2_tau);
    out.extend_from_slice(&(pis.len() as u32).to_le_bytes());
    for p in pis { out.extend_from_slice(p); }
    out
}

#[test]
fn claim_3tx_end_to_end() {
    // Phase A — generate proof.
    let seed = [0x55; 32];
    let k = 4;
    let claim_index = 3;
    let leaves: Vec<Fr> = (0..(1 << TREE_DEPTH))
        .map(|i| demo_hash(Fr::from(0x42u64), Fr::from(i as u64)))
        .collect();
    let v = generate_test_vector(k, seed, claim_index, &leaves)
        .expect("proof generation");
    eprintln!("[3tx] proof: vk={} B, proof={} B", v.vk_bytes.len(), v.proof_bytes.len());

    let leaf_hash_be: [u8; 32] = fr_to_bytes_be(&ark_fr(&v.leaf_hash));
    let root_be: [u8; 32]      = fr_to_bytes_be(&ark_fr(&v.merkle_root));
    let public_inputs: Vec<[u8; 32]> = vec![leaf_hash_be, root_be];

    // Phase B — pubkeys.
    let airdrop_pid  = Pubkey::new_unique();
    let verifier_pid = Pubkey::new_unique();
    let authority_pk = Pubkey::new_unique();
    let claimer_pk   = Pubkey::new_unique();
    let data_pk      = Pubkey::new_unique();
    let stage1_pk    = Pubkey::new_unique();
    let stage2_pk    = Pubkey::new_unique();

    let airdrop_id: u32 = 3;
    let (airdrop_pda_pk, _) = Pubkey::find_program_address(
        &[b"airdrop", authority_pk.as_array(), &airdrop_id.to_le_bytes()],
        &airdrop_pid,
    );
    let (claim_marker_pk, _) = Pubkey::find_program_address(
        &[b"claim", airdrop_pda_pk.as_array(), &leaf_hash_be],
        &airdrop_pid,
    );

    // Phase C — pre-built accounts.
    let airdrop_state = build_airdrop_state(
        authority_pk.to_bytes(), airdrop_id, root_be,
        v.kzg_vk.g1_one.0, v.kzg_vk.g2_one.0, v.kzg_vk.g2_tau.0,
        REWARD_LAMPORTS, MAX_CLAIMS,
    );
    let treasury = REWARD_LAMPORTS.saturating_mul(MAX_CLAIMS as u64);
    let mut airdrop_pda_acc = Account::new(5_000_000 + treasury, AIRDROP_STATE_SIZE, &airdrop_pid);
    airdrop_pda_acc.data = airdrop_state;

    let data_payload = build_gldn_payload(
        &v.vk_bytes, &v.proof_bytes,
        &v.kzg_vk.g1_one.0, &v.kzg_vk.g2_one.0, &v.kzg_vk.g2_tau.0,
        &public_inputs,
    );
    let mut data_acc = Account::new(2_000_000, data_payload.len(), &verifier_pid);
    data_acc.data = data_payload;

    let stage1_acc = Account::new(2_000_000, STAGE1_STATE_SIZE, &verifier_pid);
    let stage2_acc = Account::new(3_000_000, STAGE2_STATE_SIZE, &verifier_pid);
    let claimer_acc = Account::new(50_000_000, 0, &Pubkey::default());
    let claim_marker_acc = Account::new(0, 0, &Pubkey::default());

    // Phase D — Mollusk multi-program setup.
    let mut mollusk = Mollusk::new(&airdrop_pid, ZK_AIRDROP_NAME);
    mollusk.add_program(&verifier_pid, VERIFIER_NAME);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    mollusk.compute_budget.heap_size = 256 * 1024;

    let (sys_pk, sys_acc) = mollusk_svm::program::keyed_account_for_system_program();
    let verifier_acc = mollusk_svm::program::create_program_account_loader_v3(&verifier_pid);

    let nonce: u64 = 0xCAFE_DEAD_BABE_0001;

    // ── tx1: verifier::STAGE1 ──
    let stage1_ix = Instruction {
        program_id: verifier_pid,
        accounts: vec![
            AccountMeta::new_readonly(data_pk,    false),
            AccountMeta::new(stage1_pk,           false),
            AccountMeta::new_readonly(claimer_pk, true),
        ],
        data: {
            let mut d = vec![STAGE1_TAG];
            d.extend_from_slice(&nonce.to_le_bytes());
            d
        },
    };
    let accs0 = vec![
        (data_pk,     data_acc.clone()),
        (stage1_pk,   stage1_acc),
        (stage2_pk,   stage2_acc),
        (claimer_pk,  claimer_acc.clone()),
        (sys_pk,      sys_acc.clone()),
        (airdrop_pda_pk, airdrop_pda_acc.clone()),
        (claim_marker_pk, claim_marker_acc.clone()),
        (verifier_pid, verifier_acc.clone()),
    ];
    let r1 = mollusk.process_instruction(&stage1_ix, &accs0);
    eprintln!("[3tx] STAGE1   CU = {} | {:?}", r1.compute_units_consumed, r1.program_result);
    assert!(matches!(r1.program_result, ProgramResult::Success), "STAGE1 failed");

    let mut accs1 = accs0.clone();
    for (pk, a) in &r1.resulting_accounts {
        if let Some(slot) = accs1.iter_mut().find(|(p, _)| p == pk) { slot.1 = a.clone(); }
    }

    // ── tx2: verifier::STAGE2A ──
    let stage2a_ix = Instruction {
        program_id: verifier_pid,
        accounts: vec![
            AccountMeta::new_readonly(data_pk,    false),
            AccountMeta::new_readonly(stage1_pk,  false),
            AccountMeta::new(stage2_pk,           false),
            AccountMeta::new_readonly(claimer_pk, true),
        ],
        data: {
            let mut d = vec![STAGE2A_TAG];
            d.extend_from_slice(&nonce.to_le_bytes());
            d
        },
    };
    let r2 = mollusk.process_instruction(&stage2a_ix, &accs1);
    eprintln!("[3tx] STAGE2A  CU = {} | {:?}", r2.compute_units_consumed, r2.program_result);
    assert!(matches!(r2.program_result, ProgramResult::Success), "STAGE2A failed");

    let mut accs2 = accs1.clone();
    for (pk, a) in &r2.resulting_accounts {
        if let Some(slot) = accs2.iter_mut().find(|(p, _)| p == pk) { slot.1 = a.clone(); }
    }

    // ── tx3: zk-airdrop::CLAIM (CPIs STAGE3) ──
    let mut claim_data = Vec::with_capacity(1 + 32 + 8);
    claim_data.push(CLAIM_TAG);
    claim_data.extend_from_slice(&leaf_hash_be);
    claim_data.extend_from_slice(&nonce.to_le_bytes());
    let claim_ix = Instruction {
        program_id: airdrop_pid,
        accounts: vec![
            AccountMeta::new(airdrop_pda_pk,    false),     // 0 airdrop_pda (w)
            AccountMeta::new(claim_marker_pk,   false),     // 1 marker (w, init)
            AccountMeta::new(claimer_pk,        true),      // 2 claimer (signer, w)
            AccountMeta::new_readonly(sys_pk,   false),     // 3 system program
            AccountMeta::new_readonly(stage2_pk, false),    // 4 stage2_state (r)
            AccountMeta::new_readonly(verifier_pid, false), // 5 verifier program
        ],
        data: claim_data,
    };
    let r3 = mollusk.process_instruction(&claim_ix, &accs2);
    eprintln!("[3tx] CLAIM    CU = {} | {:?}", r3.compute_units_consumed, r3.program_result);
    match r3.program_result {
        ProgramResult::Success => eprintln!("[3tx] ✓ CLAIM Ok"),
        other => panic!("CLAIM failed: {other:?}"),
    }

    let total = r1.compute_units_consumed + r2.compute_units_consumed + r3.compute_units_consumed;
    eprintln!("[3tx] TOTAL    CU = {total}");

    // Phase E — assertions on post-CLAIM state.
    let resulting: std::collections::HashMap<Pubkey, Account> =
        r3.resulting_accounts.into_iter().collect();
    let post_claimer = resulting.get(&claimer_pk).unwrap();
    let post_pda     = resulting.get(&airdrop_pda_pk).unwrap();
    let post_marker  = resulting.get(&claim_marker_pk).unwrap();

    // Claimer balance increased (net of marker rent).
    assert!(post_claimer.lamports > 50_000_000 + REWARD_LAMPORTS - 5_000_000,
        "claimer lamports unexpectedly low: {}", post_claimer.lamports);
    // Airdrop PDA balance decremented by reward.
    let expected_pda = (5_000_000 + treasury) - REWARD_LAMPORTS;
    assert_eq!(post_pda.lamports, expected_pda);
    // Marker created.
    assert!(post_marker.lamports > 0);
    assert_eq!(post_marker.owner, airdrop_pid);
    // rem_claims decremented.
    let rem_offset = 8 + 32 + 4 + 32 + 32 + 4 + 64 + 128 + 128 + 8;
    let rem = u32::from_le_bytes(post_pda.data[rem_offset..rem_offset + 4].try_into().unwrap());
    assert_eq!(rem, MAX_CLAIMS - 1);

    // Each individual stage fits under the 1.4 M cap. (Total across 3 txs may
    // exceed it; that's the whole point — the 3-tx split distributes work.)
    for (label, cu) in [
        ("STAGE1",  r1.compute_units_consumed),
        ("STAGE2A", r2.compute_units_consumed),
        ("CLAIM",   r3.compute_units_consumed),
    ] {
        assert!(cu < 1_400_000, "{label} exceeded 1.4 M cap: {cu}");
    }
    eprintln!("[3tx] all post-state assertions + per-stage cap checks passed");
}
