//! End-to-end smoke test for the allowlist-merkle circuit through
//! `halo2_solana_verifier`. Generates a 16-leaf tree, picks claim_index=5,
//! verifies positive + 2 negative cases.

use allowlist_merkle_circuit::{
    demo_hash, generate_test_vector, TREE_DEPTH,
};
use halo2_solana_verifier::field::fr_to_bytes_be;
use halo2curves::bn256::Fr;
use halo2curves::ff::PrimeField;

fn ark_fr(t: &Fr) -> ark_bn254::Fr {
    let mut le = t.to_repr();
    le.as_mut().reverse();
    let mut be = [0u8; 32];
    be.copy_from_slice(le.as_ref());
    halo2_solana_verifier::field::fr_from_bytes_be(&be).expect("canonical Fr")
}

fn main() -> Result<(), anyhow::Error> {
    let seed = [11u8; 32];
    let k = 8;
    let claim_index = 5;

    eprintln!("[1/5] building {}-leaf allowlist tree (depth = {})…",
              1 << TREE_DEPTH, TREE_DEPTH);
    // Generate 16 deterministic dummy leaves — for a real airdrop these would
    // be `h(claimer_pubkey_i)` for each whitelisted wallet i.
    let leaves: Vec<Fr> = (0..(1 << TREE_DEPTH))
        .map(|i| demo_hash(Fr::from(0x42u64), Fr::from(i as u64)))
        .collect();

    eprintln!("[2/5] generating proof for claim_index = {claim_index}…");
    let v = generate_test_vector(k, seed, claim_index, &leaves)?;

    eprintln!("[3/5] vk={} B   proof={} B   leaf={:?}…",
              v.vk_bytes.len(), v.proof_bytes.len(), &v.leaf_hash.to_repr().as_ref()[..4]);

    let public_inputs: Vec<[u8; 32]> = vec![
        fr_to_bytes_be(&ark_fr(&v.leaf_hash)),
        fr_to_bytes_be(&ark_fr(&v.merkle_root)),
    ];

    eprintln!("[4/5] running halo2_solana_verifier::verify…");
    let result = halo2_solana_verifier::verify(
        &v.vk_bytes, &v.proof_bytes, &public_inputs, &v.kzg_vk,
    );
    eprintln!("[5/5] verifier returned: {result:?}");

    match &result {
        Ok(true)  => eprintln!("✓ allowlist proof verified end-to-end (claim_index={claim_index})"),
        Ok(false) => return Err(anyhow::anyhow!("verifier returned Ok(false)")),
        Err(e)    => return Err(anyhow::anyhow!("verifier error: {e}")),
    }

    // Negative: flip a byte → must reject.
    eprintln!("[+] negative: flipping mid-proof byte…");
    let mut tampered = v.proof_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    match halo2_solana_verifier::verify(&v.vk_bytes, &tampered, &public_inputs, &v.kzg_vk) {
        Ok(false) | Err(_) => eprintln!("    ✓ tampered proof rejected"),
        Ok(true) => return Err(anyhow::anyhow!("SOUNDNESS BUG: tampered proof accepted")),
    }

    // Negative: substitute leaf_hash (someone tries to claim with a leaf
    // that isn't really theirs) — must reject.
    eprintln!("[+] negative: substituting public-input leaf_hash…");
    let mut bad_pi = public_inputs.clone();
    bad_pi[0][31] ^= 0x01;
    match halo2_solana_verifier::verify(&v.vk_bytes, &v.proof_bytes, &bad_pi, &v.kzg_vk) {
        Ok(false) | Err(_) => eprintln!("    ✓ wrong leaf_hash rejected"),
        Ok(true) => return Err(anyhow::anyhow!("SOUNDNESS BUG: wrong leaf accepted")),
    }

    eprintln!();
    eprintln!("✓ allowlist-merkle circuit smoke test complete.");
    Ok(())
}
