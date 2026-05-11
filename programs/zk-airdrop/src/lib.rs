//! Sol-0z zk-airdrop program.
//!
//! Two instructions:
//!
//! - `INIT_AIRDROP` (`0x00`)
//!     Authority creates an airdrop config PDA seeded by
//!     `[b"airdrop", authority, airdrop_id_le]`. Stores merkle_root,
//!     the reference to a frozen vk-registry PDA (`(vk_authority, vk_id)`),
//!     the KZG verifier params (g1_one, g2_one, g2_tau — 320 bytes), the
//!     reward per claim, and `remaining_claims`. Locks
//!     `reward * max_claims` lamports of treasury in the PDA.
//!
//! - `CLAIM` (`0x01`)
//!     Claimer submits `(leaf_hash, proof, public_inputs[leaf_hash, root])`.
//!     The program:
//!       1. Re-derives the expected `claim_marker_pda` from
//!          `[b"claim", airdrop_pda, leaf_hash]`. Account passed must match.
//!       2. CPI's into `verifier-program::VERIFY_FROM_PDA` with the
//!          vk_pda + a pre-loaded GLDP0001 data account.
//!       3. On verifier success: initializes `claim_marker_pda`
//!          (existence = already claimed), transfers reward to claimer,
//!          decrements `remaining_claims`.
//!
//! Double-claim is prevented by the claim_marker PDA: if the seeds
//! `(airdrop_pda, leaf_hash)` already point at an existing program-owned
//! account, the second create call hits
//! `system::CreateAccount::ALREADY_IN_USE`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
use alloc::vec::Vec;

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    sysvar::Sysvar,
    msg,
};
use solana_system_interface::instruction as system_instruction;
use solana_system_interface::program as system_program;

#[cfg(feature = "bpf-entrypoint")]
solana_program::entrypoint!(process_instruction);

pub mod errors {
    pub const MALFORMED_INPUT:       u32 = 0x500;
    pub const BAD_ACCOUNTS:          u32 = 0x501;
    pub const BAD_PDA:               u32 = 0x502;
    pub const ALREADY_CLAIMED:       u32 = 0x503;
    pub const AIRDROP_EXHAUSTED:     u32 = 0x504;
    pub const VERIFIER_FAILED:       u32 = 0x505;
    pub const INVALID_AIRDROP_STATE: u32 = 0x506;
}

pub const INIT_TAG:  u8 = 0x00;
pub const CLAIM_TAG: u8 = 0x01;

pub const AIRDROP_MAGIC: &[u8; 8] = b"AIRD0001";

/// Airdrop config PDA layout — fixed, packed.
///   magic        : [u8; 8]   = b"AIRD0001"
///   authority    : [u8; 32]
///   airdrop_id   : u32 LE
///   merkle_root  : [u8; 32]
///   vk_authority : [u8; 32]   (authority who registered VK in vk-registry)
///   vk_id        : u32 LE
///   kzg_g1_one   : [u8; 64]
///   kzg_g2_one   : [u8; 128]
///   kzg_g2_tau   : [u8; 128]
///   reward_lams  : u64 LE
///   rem_claims   : u32 LE
///   _padding     : 4 B  (align)
/// Total: 8 + 32 + 4 + 32 + 32 + 4 + 64 + 128 + 128 + 8 + 4 + 4 = 448 bytes.
pub const AIRDROP_STATE_SIZE: usize = 448;

/// Pinocchio-free helper: serialize the airdrop config into a fixed-size
/// `[u8; AIRDROP_STATE_SIZE]` buffer. Useful for tests + CLI.
#[derive(Clone, Debug)]
pub struct AirdropState {
    pub authority:     [u8; 32],
    pub airdrop_id:    u32,
    pub merkle_root:   [u8; 32],
    pub vk_authority:  [u8; 32],
    pub vk_id:         u32,
    pub kzg_g1_one:    [u8; 64],
    pub kzg_g2_one:    [u8; 128],
    pub kzg_g2_tau:    [u8; 128],
    pub reward_lams:   u64,
    pub rem_claims:    u32,
}

impl AirdropState {
    pub fn serialize(&self, out: &mut [u8]) -> Result<(), u32> {
        if out.len() < AIRDROP_STATE_SIZE {
            return Err(errors::INVALID_AIRDROP_STATE);
        }
        let mut cur = 0usize;
        out[cur..cur + 8].copy_from_slice(AIRDROP_MAGIC); cur += 8;
        out[cur..cur + 32].copy_from_slice(&self.authority); cur += 32;
        out[cur..cur + 4].copy_from_slice(&self.airdrop_id.to_le_bytes()); cur += 4;
        out[cur..cur + 32].copy_from_slice(&self.merkle_root); cur += 32;
        out[cur..cur + 32].copy_from_slice(&self.vk_authority); cur += 32;
        out[cur..cur + 4].copy_from_slice(&self.vk_id.to_le_bytes()); cur += 4;
        out[cur..cur + 64].copy_from_slice(&self.kzg_g1_one); cur += 64;
        out[cur..cur + 128].copy_from_slice(&self.kzg_g2_one); cur += 128;
        out[cur..cur + 128].copy_from_slice(&self.kzg_g2_tau); cur += 128;
        out[cur..cur + 8].copy_from_slice(&self.reward_lams.to_le_bytes()); cur += 8;
        out[cur..cur + 4].copy_from_slice(&self.rem_claims.to_le_bytes()); cur += 4;
        // 4-byte zero padding to align to AIRDROP_STATE_SIZE.
        for b in &mut out[cur..AIRDROP_STATE_SIZE] { *b = 0; }
        Ok(())
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, u32> {
        if data.len() < AIRDROP_STATE_SIZE {
            return Err(errors::INVALID_AIRDROP_STATE);
        }
        if &data[..8] != AIRDROP_MAGIC {
            return Err(errors::INVALID_AIRDROP_STATE);
        }
        let mut authority = [0u8; 32];      authority.copy_from_slice(&data[8..40]);
        let airdrop_id  = u32::from_le_bytes(data[40..44].try_into().unwrap());
        let mut merkle_root = [0u8; 32];    merkle_root.copy_from_slice(&data[44..76]);
        let mut vk_authority = [0u8; 32];   vk_authority.copy_from_slice(&data[76..108]);
        let vk_id       = u32::from_le_bytes(data[108..112].try_into().unwrap());
        let mut g1_one  = [0u8; 64];        g1_one.copy_from_slice(&data[112..176]);
        let mut g2_one  = [0u8; 128];       g2_one.copy_from_slice(&data[176..304]);
        let mut g2_tau  = [0u8; 128];       g2_tau.copy_from_slice(&data[304..432]);
        let reward_lams = u64::from_le_bytes(data[432..440].try_into().unwrap());
        let rem_claims  = u32::from_le_bytes(data[440..444].try_into().unwrap());

        Ok(AirdropState {
            authority, airdrop_id, merkle_root, vk_authority, vk_id,
            kzg_g1_one: g1_one, kzg_g2_one: g2_one, kzg_g2_tau: g2_tau,
            reward_lams, rem_claims,
        })
    }
}

// ---------------------------------------------------------------------------
// Entry point dispatch
// ---------------------------------------------------------------------------

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let tag = data.first().copied()
        .ok_or(ProgramError::Custom(errors::MALFORMED_INPUT))?;
    match tag {
        INIT_TAG  => handle_init(program_id, accounts, &data[1..]),
        CLAIM_TAG => handle_claim(program_id, accounts, &data[1..]),
        _ => Err(ProgramError::Custom(errors::MALFORMED_INPUT)),
    }
}

// ---------------------------------------------------------------------------
// INIT_AIRDROP
// instruction_data (after tag):
//   airdrop_id      : u32 LE
//   merkle_root     : [u8; 32]
//   vk_authority    : [u8; 32]
//   vk_id           : u32 LE
//   kzg_g1_one      : [u8; 64]
//   kzg_g2_one      : [u8; 128]
//   kzg_g2_tau      : [u8; 128]
//   reward_lams     : u64 LE
//   max_claims      : u32 LE
// total: 4 + 32 + 32 + 4 + 64 + 128 + 128 + 8 + 4 = 404 bytes
//
// accounts:
//   [0] airdrop_pda     (writable, pre-allocated by off-chain client)
//   [1] authority       (signer, will fund reward treasury)
//   [2] system_program  (used for the SOL transfer)
// ---------------------------------------------------------------------------
const INIT_ARGS_SIZE: usize = 4 + 32 + 32 + 4 + 64 + 128 + 128 + 8 + 4;

fn handle_init(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != INIT_ARGS_SIZE {
        return Err(ProgramError::Custom(errors::MALFORMED_INPUT));
    }
    let mut iter = accounts.iter();
    let airdrop_pda    = next_account_info(&mut iter)?;
    let authority      = next_account_info(&mut iter)?;
    let system_prog    = next_account_info(&mut iter)?;

    if !authority.is_signer {
        return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
    }
    if !airdrop_pda.is_writable {
        return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
    }
    if *system_prog.key != system_program::id() {
        return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
    }

    // Parse args.
    let airdrop_id    = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let mut merkle_root = [0u8; 32];   merkle_root.copy_from_slice(&data[4..36]);
    let mut vk_authority = [0u8; 32];  vk_authority.copy_from_slice(&data[36..68]);
    let vk_id         = u32::from_le_bytes(data[68..72].try_into().unwrap());
    let mut g1_one    = [0u8; 64];     g1_one.copy_from_slice(&data[72..136]);
    let mut g2_one    = [0u8; 128];    g2_one.copy_from_slice(&data[136..264]);
    let mut g2_tau    = [0u8; 128];    g2_tau.copy_from_slice(&data[264..392]);
    let reward_lams   = u64::from_le_bytes(data[392..400].try_into().unwrap());
    let max_claims    = u32::from_le_bytes(data[400..404].try_into().unwrap());

    // Derive expected airdrop PDA + bump.
    let (expected_pda, bump) = Pubkey::find_program_address(
        &[b"airdrop", authority.key.as_ref(), &airdrop_id.to_le_bytes()],
        program_id,
    );
    if *airdrop_pda.key != expected_pda {
        return Err(ProgramError::Custom(errors::BAD_PDA));
    }

    // If airdrop_pda already initialized (magic present), reject.
    if airdrop_pda.lamports() > 0 && *airdrop_pda.owner == *program_id {
        let pda_data = airdrop_pda.try_borrow_data()?;
        if pda_data.len() >= 8 && &pda_data[..8] == AIRDROP_MAGIC {
            return Err(ProgramError::Custom(errors::INVALID_AIRDROP_STATE));
        }
    }

    // Self-allocate the PDA via `invoke_signed`. Off-chain callers can't
    // sign for a PDA, so we do it here. Funded in one shot with rent +
    // reward * max_claims so the PDA carries the full treasury immediately.
    let rent = Rent::get()?;
    let rent_lams = rent.minimum_balance(AIRDROP_STATE_SIZE);
    let treasury_lams = reward_lams
        .checked_mul(max_claims as u64)
        .ok_or(ProgramError::Custom(errors::MALFORMED_INPUT))?;
    let total_lams = rent_lams
        .checked_add(treasury_lams)
        .ok_or(ProgramError::Custom(errors::MALFORMED_INPUT))?;

    let create_ix = system_instruction::create_account(
        authority.key,
        airdrop_pda.key,
        total_lams,
        AIRDROP_STATE_SIZE as u64,
        program_id,
    );
    invoke_signed(
        &create_ix,
        &[authority.clone(), airdrop_pda.clone(), system_prog.clone()],
        &[&[b"airdrop", authority.key.as_ref(), &airdrop_id.to_le_bytes(), &[bump]]],
    )?;

    // Write state.
    let state = AirdropState {
        authority: authority.key.to_bytes(),
        airdrop_id,
        merkle_root,
        vk_authority,
        vk_id,
        kzg_g1_one: g1_one,
        kzg_g2_one: g2_one,
        kzg_g2_tau: g2_tau,
        reward_lams,
        rem_claims: max_claims,
    };
    let mut pda_data = airdrop_pda.try_borrow_mut_data()?;
    state.serialize(&mut pda_data).map_err(ProgramError::Custom)?;

    msg!("zk-airdrop: init ok, airdrop_id={}, max_claims={}, reward={}",
         airdrop_id, max_claims, reward_lams);
    Ok(())
}

// ---------------------------------------------------------------------------
// CLAIM (3-tx pattern, v2)
//
// instruction_data (after tag):
//   leaf_hash : [u8; 32]   — claimer's leaf in the Merkle tree
//   nonce     : u64 LE     — must match Stage1Output.nonce / Stage2Output.nonce
//
// accounts:
//   [0] airdrop_pda      (writable)         — config + reward treasury
//   [1] claim_marker_pda (writable, init)   — existence = claimed
//   [2] claimer          (signer, writable) — receives reward
//   [3] system_program                       — for claim_marker init
//   [4] stage2_state     (readonly)         — claimer's Stage2Output PDA
//                                              from the prior STAGE1+STAGE2A
//                                              txs (verifier::STAGE3 reads it)
//   [5] verifier_program (readonly)         — halo2-solana-verifier-program
//
// Soundness chain (why this is sound without a 1-tx full verify):
//   1. Prover ran STAGE1 with public_inputs = [leaf_hash, airdrop.merkle_root].
//      Stage1Output's `instance_hash = keccak(public_inputs flat)` got pinned.
//   2. STAGE2A carried instance_hash forward into Stage2Output.
//   3. zk-airdrop CLAIM re-computes the expected instance_hash off
//      `(leaf_hash, airdrop.merkle_root)` and compares against
//      `stage2.instance_hash`. Mismatch → reject (BAD_PROOF_BINDING).
//      This guarantees the proof was generated against THIS specific
//      airdrop's merkle_root, not someone else's.
//   4. STAGE3 CPI runs MSM + pairing. If the pairing accepts AND the
//      instance_hash matched, the proof's algebraic claim ("there exists
//      a path from leaf_hash to merkle_root") holds.
// ---------------------------------------------------------------------------

const STAGE3_TAG: u8 = 0x05;
const STAGE2_LEN_PREFIX: usize = 4;

// Layout of `Stage2Output` in the stage2_state account (after the 4-byte LE
// length prefix that verifier-program writes). We only read the fields we
// need: the trailing `(instance_hash, payer, nonce)` block. Stage2Output
// byte format is in `crates/verifier/src/stage_state.rs`. The block we read
// is always the LAST 32+32+32+32+8 = 136 bytes of the Stage2Output blob.
fn read_stage2_tail(stage2_data: &[u8])
    -> Result<([u8; 32], [u8; 32], u64), u32>
{
    if stage2_data.len() < STAGE2_LEN_PREFIX {
        return Err(errors::INVALID_AIRDROP_STATE);
    }
    let stored_len = u32::from_le_bytes(
        stage2_data[0..4].try_into().map_err(|_| errors::INVALID_AIRDROP_STATE)?,
    ) as usize;
    let end = STAGE2_LEN_PREFIX
        .checked_add(stored_len)
        .ok_or(errors::INVALID_AIRDROP_STATE)?;
    if end > stage2_data.len() || stored_len < 32 + 32 + 32 + 32 + 8 {
        return Err(errors::INVALID_AIRDROP_STATE);
    }
    // Stage2Output bytes end with: ... vk_hash[32] | proof_hash[32]
    //                              | instance_hash[32] | payer[32] | nonce[8]
    // Working back from `end`:
    //   nonce starts at         end -  8
    //   payer starts at         end - 40
    //   instance_hash starts at end - 72
    let ih_start = end - 72;
    let mut instance_hash = [0u8; 32];
    instance_hash.copy_from_slice(&stage2_data[ih_start..ih_start + 32]);
    let mut payer = [0u8; 32];
    payer.copy_from_slice(&stage2_data[ih_start + 32..ih_start + 64]);
    let nonce = u64::from_le_bytes(
        stage2_data[ih_start + 64..ih_start + 72]
            .try_into()
            .map_err(|_| errors::INVALID_AIRDROP_STATE)?,
    );
    Ok((instance_hash, payer, nonce))
}

/// Compute `keccak256(leaf_hash_be || merkle_root_be)`. The verifier's
/// `compute_replay_hashes` does the same concatenation when stage1
/// computes `instance_hash`, so the two sides must agree.
fn expected_instance_hash(leaf_hash: &[u8; 32], merkle_root: &[u8; 32]) -> [u8; 32] {
    let mut concat = [0u8; 64];
    concat[..32].copy_from_slice(leaf_hash);
    concat[32..].copy_from_slice(merkle_root);
    solana_program::keccak::hashv(&[&concat]).to_bytes()
}

fn handle_claim(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 32 + 8 {
        return Err(ProgramError::Custom(errors::MALFORMED_INPUT));
    }
    let mut leaf_hash = [0u8; 32];
    leaf_hash.copy_from_slice(&data[..32]);
    let nonce = u64::from_le_bytes(data[32..40].try_into().unwrap());

    let mut iter = accounts.iter();
    let airdrop_pda      = next_account_info(&mut iter)?;
    let claim_marker_pda = next_account_info(&mut iter)?;
    let claimer          = next_account_info(&mut iter)?;
    let system_prog      = next_account_info(&mut iter)?;
    let stage2_state     = next_account_info(&mut iter)?;
    let verifier_program = next_account_info(&mut iter)?;

    if !claimer.is_signer {
        return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
    }
    if !airdrop_pda.is_writable {
        return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
    }
    if *system_prog.key != system_program::id() {
        return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
    }

    // Load airdrop state.
    let mut state = {
        let pda_data = airdrop_pda.try_borrow_data()?;
        AirdropState::deserialize(&pda_data).map_err(ProgramError::Custom)?
    };

    if state.rem_claims == 0 {
        return Err(ProgramError::Custom(errors::AIRDROP_EXHAUSTED));
    }

    // Derive expected claim_marker PDA and check absence.
    let (expected_marker, marker_bump) = Pubkey::find_program_address(
        &[b"claim", airdrop_pda.key.as_ref(), &leaf_hash],
        program_id,
    );
    if *claim_marker_pda.key != expected_marker {
        return Err(ProgramError::Custom(errors::BAD_PDA));
    }
    if claim_marker_pda.lamports() > 0 || *claim_marker_pda.owner != system_program::id() {
        return Err(ProgramError::Custom(errors::ALREADY_CLAIMED));
    }

    // Read stage2_state tail and verify the proof-binding.
    let stage2_data = stage2_state.try_borrow_data()?;
    let (instance_hash, payer, stage2_nonce) =
        read_stage2_tail(&stage2_data).map_err(ProgramError::Custom)?;
    drop(stage2_data);

    // payer in Stage2Output must equal claimer (they ran STAGE1+STAGE2A).
    if payer != claimer.key.to_bytes() {
        return Err(ProgramError::Custom(errors::VERIFIER_FAILED));
    }
    if stage2_nonce != nonce {
        return Err(ProgramError::Custom(errors::VERIFIER_FAILED));
    }

    // Pin the proof to THIS airdrop: instance_hash must hash
    // `[leaf_hash || merkle_root]` exactly.
    let expected = expected_instance_hash(&leaf_hash, &state.merkle_root);
    if instance_hash != expected {
        return Err(ProgramError::Custom(errors::VERIFIER_FAILED));
    }

    // CPI verifier::STAGE3 [stage2_state RO, claimer signer].
    let mut stage3_data = alloc::vec::Vec::with_capacity(1 + 8);
    stage3_data.push(STAGE3_TAG);
    stage3_data.extend_from_slice(&nonce.to_le_bytes());
    let verifier_ix = solana_program::instruction::Instruction {
        program_id: *verifier_program.key,
        accounts: alloc::vec![
            solana_program::instruction::AccountMeta::new_readonly(*stage2_state.key, false),
            solana_program::instruction::AccountMeta::new(*claimer.key, true),
        ],
        data: stage3_data,
    };
    solana_program::program::invoke(
        &verifier_ix,
        &[stage2_state.clone(), claimer.clone(), verifier_program.clone()],
    )
    .map_err(|_| ProgramError::Custom(errors::VERIFIER_FAILED))?;

    // Verifier accepted — initialize claim_marker_pda (8 bytes = rent-min).
    let rent = Rent::get()?;
    let marker_size: usize = 8;
    let marker_lams = rent.minimum_balance(marker_size);
    let create_marker_ix = system_instruction::create_account(
        claimer.key,
        claim_marker_pda.key,
        marker_lams,
        marker_size as u64,
        program_id,
    );
    invoke_signed(
        &create_marker_ix,
        &[claimer.clone(), claim_marker_pda.clone(), system_prog.clone()],
        &[&[b"claim", airdrop_pda.key.as_ref(), &leaf_hash, &[marker_bump]]],
    )?;
    // Marker data is zeros — existence is the signal.

    // Transfer reward from airdrop_pda → claimer.
    **airdrop_pda.try_borrow_mut_lamports()? = airdrop_pda
        .lamports()
        .checked_sub(state.reward_lams)
        .ok_or(ProgramError::Custom(errors::AIRDROP_EXHAUSTED))?;
    **claimer.try_borrow_mut_lamports()? = claimer
        .lamports()
        .checked_add(state.reward_lams)
        .ok_or(ProgramError::ArithmeticOverflow)?;

    // Decrement remaining_claims + write back.
    state.rem_claims = state.rem_claims.saturating_sub(1);
    let mut pda_data = airdrop_pda.try_borrow_mut_data()?;
    state.serialize(&mut pda_data).map_err(ProgramError::Custom)?;

    msg!("zk-airdrop: claim ok, transferred {} lamports, rem={}",
         state.reward_lams, state.rem_claims);
    Ok(())
}

// ---------------------------------------------------------------------------
// Host-side unit tests for serialization + parser invariants.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_state() -> AirdropState {
        AirdropState {
            authority:    [0xAA; 32],
            airdrop_id:   42,
            merkle_root:  [0xBB; 32],
            vk_authority: [0xCC; 32],
            vk_id:        99,
            kzg_g1_one:   [0x01; 64],
            kzg_g2_one:   [0x02; 128],
            kzg_g2_tau:   [0x03; 128],
            reward_lams:  100_000_000,
            rem_claims:   16,
        }
    }

    #[test]
    fn state_size_constant() {
        assert_eq!(AIRDROP_STATE_SIZE, 448);
    }

    #[test]
    fn state_roundtrip() {
        let s = synth_state();
        let mut buf = std::vec![0u8; AIRDROP_STATE_SIZE];
        s.serialize(&mut buf).unwrap();
        let r = AirdropState::deserialize(&buf).unwrap();
        assert_eq!(r.authority, s.authority);
        assert_eq!(r.airdrop_id, s.airdrop_id);
        assert_eq!(r.merkle_root, s.merkle_root);
        assert_eq!(r.vk_authority, s.vk_authority);
        assert_eq!(r.vk_id, s.vk_id);
        assert_eq!(r.kzg_g1_one, s.kzg_g1_one);
        assert_eq!(r.kzg_g2_one, s.kzg_g2_one);
        assert_eq!(r.kzg_g2_tau, s.kzg_g2_tau);
        assert_eq!(r.reward_lams, s.reward_lams);
        assert_eq!(r.rem_claims, s.rem_claims);
    }

    #[test]
    fn state_rejects_bad_magic() {
        let mut buf = std::vec![0u8; AIRDROP_STATE_SIZE];
        synth_state().serialize(&mut buf).unwrap();
        buf[0] = b'X';
        assert!(AirdropState::deserialize(&buf).is_err());
    }

    #[test]
    fn state_rejects_short_buffer() {
        let buf = std::vec![0u8; 10];
        assert!(AirdropState::deserialize(&buf).is_err());
    }
}
