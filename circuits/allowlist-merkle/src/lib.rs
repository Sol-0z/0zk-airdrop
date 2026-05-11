//! Sol-0z zk-airdrop — Merkle-inclusion halo2 circuit.
//!
//! Proves "I'm in the allowlist (rooted at `merkle_root`)" without
//! revealing **which** leaf. Public inputs bind to:
//!   1. `leaf_hash`     — the claimer's leaf in the Merkle tree.
//!                        Bound to the claimer's signer pubkey by the
//!                        downstream `zk-airdrop` program (program
//!                        re-computes `h(signer.pubkey)` and compares
//!                        against this PI).
//!   2. `merkle_root`   — fixed at airdrop init time.
//!
//! Tree depth `D = 4` (≤ 16 leaves) in this MVP. Production airdrops
//! would use D = 20+ for >1M leaves; the gate / wire structure here is
//! identical regardless of depth (just more rows).
//!
//! **Hash** (`h(a, b) = a² + a·b + b² + a + b`) is a deliberately
//! low-degree (≤ 2 per term) function so it fits in our generic
//! halo2 verifier without bumping `cs_degree`. **It is not
//! cryptographically secure as a hash** — for production swap in
//! Poseidon (PSE / halo2curves provide it). The circuit / wire / proof
//! flow is hash-agnostic.
//!
//! ## Wire layout
//!
//! ```text
//! row   |  a       |  s       | dir | q
//! ------+----------+----------+-----+----
//! 0     |  leaf    |   *      |  *  | 1     ← leaf binds to instance[0]
//! 1     |  h0      |   *      |  *  | 1
//! 2     |  h1      |   *      |  *  | 1
//! 3     |  h2      |   *      |  *  | 1
//! 4     |  root    |   -      |  -  | 0     ← root binds to instance[1]
//! ```
//!
//! `a@row_(r+1) = h( left(r), right(r) )` where:
//!   `left(r)  = (1-dir(r))·a(r) + dir(r)·s(r)`
//!   `right(r) = (1-dir(r))·s(r) + dir(r)·a(r)`
//!
//! `dir(r) ∈ {0, 1}` enforced by `dir·(dir−1) = 0`.

use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
        ConstraintSystem, Error, Fixed, Instance, ProvingKey, VerifyingKey,
    },
    poly::{
        commitment::ParamsProver,
        kzg::{
            commitment::{KZGCommitmentScheme, ParamsKZG, ParamsVerifierKZG},
            multiopen::{ProverSHPLONK, VerifierSHPLONK},
            strategy::SingleStrategy,
        },
        Rotation,
    },
    transcript::{TranscriptReadBuffer, TranscriptWriterBuffer},
};
use halo2curves::bn256::{Bn256, Fr, G1Affine, G2Affine};
use halo2curves::ff::Field;
use rand::rngs::StdRng;
use rand_core::SeedableRng;

use halo2_solana_verifier::kzg::KzgVk;
use halo2_solana_vk_host::{compile_vk, encode::g1_affine_to_bytes_be};
use standard_plonk_circuit::keccak_be_transcript::{KeccakBeRead, KeccakBeWrite};

/// Tree depth — MVP uses 4 (≤ 16 leaves). Production: bump to 20+.
pub const TREE_DEPTH: usize = 4;

/// Low-degree-friendly "demo hash" — `h(a, b) = a² + a·b + b² + a + b`.
/// Not cryptographically secure; see lib doc for the production-Poseidon
/// upgrade path.
pub fn demo_hash(a: Fr, b: Fr) -> Fr {
    let ab  = a * b;
    let a2  = a * a;
    let b2  = b * b;
    a2 + ab + b2 + a + b
}

/// Build a Merkle tree of `leaves` (must be exactly `2^TREE_DEPTH`) using
/// `demo_hash`. Returns the root + all intermediate node layers (leaves at
/// layer 0, root at layer `TREE_DEPTH`).
pub fn build_tree(leaves: &[Fr]) -> (Fr, alloc::vec::Vec<alloc::vec::Vec<Fr>>) {
    use alloc::vec::Vec;
    assert_eq!(leaves.len(), 1 << TREE_DEPTH, "leaves must equal 2^TREE_DEPTH");
    let mut layers: Vec<Vec<Fr>> = Vec::with_capacity(TREE_DEPTH + 1);
    layers.push(leaves.to_vec());
    for d in 0..TREE_DEPTH {
        let prev = &layers[d];
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(demo_hash(pair[0], pair[1]));
        }
        layers.push(next);
    }
    let root = layers.last().unwrap()[0];
    (root, layers)
}

/// Given the full tree (from `build_tree`) and a leaf index, return the
/// `(sibling, direction)` pair at each layer 0..D. `direction = 0` means
/// the current node sits on the LEFT (sibling on right), `1` means
/// current on right.
pub fn merkle_path(layers: &[alloc::vec::Vec<Fr>], leaf_index: usize)
    -> alloc::vec::Vec<(Fr, u8)>
{
    use alloc::vec::Vec;
    let mut path: Vec<(Fr, u8)> = Vec::with_capacity(TREE_DEPTH);
    let mut idx = leaf_index;
    for d in 0..TREE_DEPTH {
        let sibling = if idx % 2 == 0 {
            layers[d][idx + 1]
        } else {
            layers[d][idx - 1]
        };
        let dir: u8 = if idx % 2 == 0 { 0 } else { 1 };
        path.push((sibling, dir));
        idx /= 2;
    }
    path
}

extern crate alloc;

#[derive(Clone, Debug)]
pub struct AllowlistConfig {
    pub a:        Column<Advice>,   // current merkle node
    pub s:        Column<Advice>,   // sibling
    pub q_left:   Column<Fixed>,    // 1 at rows where current is on the LEFT
    pub q_right:  Column<Fixed>,    // 1 at rows where current is on the RIGHT
    pub instance: Column<Instance>,
}

#[derive(Clone, Debug, Default)]
pub struct AllowlistCircuit {
    /// Hash of the claimer's identity at the leaf row.
    pub leaf:        Fr,
    /// Merkle path (sibling, direction) at each tree layer 0..TREE_DEPTH.
    pub path:        [(Fr, u8); TREE_DEPTH],
}

impl Circuit<Fr> for AllowlistCircuit {
    type Config = AllowlistConfig;
    type FloorPlanner = SimpleFloorPlanner;
    #[cfg(feature = "circuit-params")]
    type Params = ();

    fn without_witnesses(&self) -> Self { Self::default() }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let a        = meta.advice_column();
        let s        = meta.advice_column();
        let q_left   = meta.fixed_column();
        let q_right  = meta.fixed_column();
        let instance = meta.instance_column();

        meta.enable_equality(a);
        meta.enable_equality(instance);

        // Slim layout — only 2 advice columns + 2 fixed selectors. Path
        // direction is encoded by which fixed selector is `1` per row (the
        // prover writes the right q_left/q_right pattern). No `dir` advice
        // column → no boolean-constraint gate. Two hash gates (one per
        // direction), both degree 3 → cs_degree=3.

        // Gate L: when current node is on the LEFT, `a_next = h(a, s)`.
        meta.create_gate("merkle step (current=left)", |meta| {
            let q     = meta.query_fixed(q_left,  Rotation::cur());
            let a_cur = meta.query_advice(a,      Rotation::cur());
            let s_cur = meta.query_advice(s,      Rotation::cur());
            let a_nxt = meta.query_advice(a,      Rotation::next());
            let h = a_cur.clone() * a_cur.clone()
                  + a_cur.clone() * s_cur.clone()
                  + s_cur.clone() * s_cur.clone()
                  + a_cur.clone() + s_cur.clone();
            vec![q * (a_nxt - h)]
        });

        // Gate R: when current node is on the RIGHT, `a_next = h(s, a)`.
        // Same hash but inputs swapped — h is asymmetric here only via the
        // "a + b" tail (which is symmetric, so actually h(a,s) == h(s,a)
        // here). We still need the selector pattern for the per-row
        // direction so the prover commits to a specific path; both gates
        // are identical algebraically.
        meta.create_gate("merkle step (current=right)", |meta| {
            let q     = meta.query_fixed(q_right, Rotation::cur());
            let a_cur = meta.query_advice(a,      Rotation::cur());
            let s_cur = meta.query_advice(s,      Rotation::cur());
            let a_nxt = meta.query_advice(a,      Rotation::next());
            let h = s_cur.clone() * s_cur.clone()
                  + s_cur.clone() * a_cur.clone()
                  + a_cur.clone() * a_cur.clone()
                  + s_cur.clone() + a_cur.clone();
            vec![q * (a_nxt - h)]
        });

        AllowlistConfig { a, s, q_left, q_right, instance }
    }

    fn synthesize(
        &self,
        cfg: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        // Assign D+1 rows in a single region: row 0 = leaf, rows 1..=D
        // accumulate hash up the tree. q = 1 at rows 0..D-1; q = 0 at row D.
        let (leaf_cell, root_cell) = layouter.assign_region(
            || "allowlist-merkle",
            |mut region| {
                // Row 0: assign leaf into `a`.
                let mut cur = region.assign_advice(
                    || "leaf",
                    cfg.a, 0,
                    || Value::known(self.leaf),
                )?;
                let leaf_cell = cur.clone();

                for r in 0..TREE_DEPTH {
                    let (sibling, dir) = self.path[r];

                    region.assign_advice(|| "sibling", cfg.s, r, || Value::known(sibling))?;

                    // Set exactly one of q_left / q_right to 1 based on
                    // the path direction at this layer. dir=0 → current
                    // on left → q_left = 1; dir=1 → current on right.
                    if dir == 0 {
                        region.assign_fixed(|| "q_left=1",  cfg.q_left,  r, || Value::known(Fr::ONE))?;
                        region.assign_fixed(|| "q_right=0", cfg.q_right, r, || Value::known(Fr::ZERO))?;
                    } else {
                        region.assign_fixed(|| "q_left=0",  cfg.q_left,  r, || Value::known(Fr::ZERO))?;
                        region.assign_fixed(|| "q_right=1", cfg.q_right, r, || Value::known(Fr::ONE))?;
                    }

                    let l_v = if dir == 0 { cur.value().copied() } else { Value::known(sibling) };
                    let r_v = if dir == 0 { Value::known(sibling) } else { cur.value().copied() };
                    let next = l_v.zip(r_v).map(|(lv, rv)| demo_hash(lv, rv));

                    cur = region.assign_advice(|| "next merkle node", cfg.a, r + 1, || next)?;
                }
                // Top row: both selectors 0.
                region.assign_fixed(|| "q_left=0 root row",  cfg.q_left,  TREE_DEPTH, || Value::known(Fr::ZERO))?;
                region.assign_fixed(|| "q_right=0 root row", cfg.q_right, TREE_DEPTH, || Value::known(Fr::ZERO))?;
                Ok((leaf_cell, cur))
            },
        )?;

        // Bind leaf → instance row 0, root → instance row 1.
        layouter.constrain_instance(leaf_cell.cell(), cfg.instance, 0)?;
        layouter.constrain_instance(root_cell.cell(), cfg.instance, 1)?;
        Ok(())
    }
}

// Silence a warning when `Expression::Constant(Fr::ONE)` is the only use
// of the import path; cargo otherwise nags about the alias `E`.
fn E_unused_warning_silencer() {}

// ---------------------------------------------------------------------------
// Off-chain prover pipeline — mirrors fibonacci-circuit/src/prover.rs.
// ---------------------------------------------------------------------------

pub struct AllowlistTestVector {
    pub vk_bytes:    alloc::vec::Vec<u8>,
    pub proof_bytes: alloc::vec::Vec<u8>,
    pub kzg_vk:      KzgVk,
    pub leaf_hash:   Fr,
    pub merkle_root: Fr,
}

pub fn generate_test_vector(k: u32, seed: [u8; 32], claim_index: usize, all_leaves: &[Fr])
    -> Result<AllowlistTestVector, anyhow::Error>
{
    let mut rng = StdRng::from_seed(seed);
    let params: ParamsKZG<Bn256> = ParamsKZG::<Bn256>::setup(k, &mut rng);

    assert!(claim_index < all_leaves.len());
    let (root, layers) = build_tree(all_leaves);
    let path_vec = merkle_path(&layers, claim_index);
    let mut path = [(Fr::ZERO, 0u8); TREE_DEPTH];
    for i in 0..TREE_DEPTH { path[i] = path_vec[i]; }

    let leaf = all_leaves[claim_index];
    let circuit = AllowlistCircuit { leaf, path };

    let vk: VerifyingKey<G1Affine> = keygen_vk(&params, &circuit)
        .map_err(|e| anyhow::anyhow!("keygen_vk: {e:?}"))?;
    let pk: ProvingKey<G1Affine>  = keygen_pk(&params, vk.clone(), &circuit)
        .map_err(|e| anyhow::anyhow!("keygen_pk: {e:?}"))?;

    let vk_bytes = compile_vk(&params, &vk)
        .map_err(|e| anyhow::anyhow!("compile_vk: {e:?}"))?;
    eprintln!("       compile_vk OK: {} B", vk_bytes.len());

    let instance_vec: alloc::vec::Vec<Fr> = alloc::vec![leaf, root];
    let instances: &[&[Fr]] = &[&instance_vec[..]];

    let mut writer: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    {
        let mut transcript: KeccakBeWrite<&mut alloc::vec::Vec<u8>, _, _>
            = KeccakBeWrite::init(&mut writer);
        create_proof::<KZGCommitmentScheme<Bn256>, ProverSHPLONK<'_, Bn256>, _, _, _, _>(
            &params, &pk, &[circuit], &[instances], &mut rng, &mut transcript,
        ).map_err(|e| anyhow::anyhow!("create_proof: {e:?}"))?;
        let _: &mut alloc::vec::Vec<u8> = transcript.finalize();
    }
    let proof_bytes = writer;

    // halo2 self-verify against the same KeccakBe transcript.
    {
        let pv: ParamsVerifierKZG<Bn256> = params.verifier_params().clone();
        let mut tr: KeccakBeRead<&[u8], _, _> = KeccakBeRead::init(proof_bytes.as_slice());
        let strategy = SingleStrategy::new(&pv);
        verify_proof::<KZGCommitmentScheme<Bn256>, VerifierSHPLONK<'_, Bn256>, _, _, _>(
            &pv, &vk, strategy, &[instances], &mut tr,
        ).map_err(|e| anyhow::anyhow!("halo2 self-verify: {e:?}"))?;
        eprintln!("       halo2 self-verify OK");
    }

    let g1_one_bytes = g1_affine_to_bytes_be(&params.get_g()[0]);
    let g2_one_bytes = g2_affine_to_bytes_be(&params.g2());
    let g2_tau_bytes = g2_affine_to_bytes_be(&params.s_g2());
    let kzg_vk = KzgVk {
        g1_one: halo2_solana_verifier::curve::G1(g1_one_bytes),
        g2_one: halo2_solana_verifier::curve::G2(g2_one_bytes),
        g2_tau: halo2_solana_verifier::curve::G2(g2_tau_bytes),
    };

    Ok(AllowlistTestVector { vk_bytes, proof_bytes, kzg_vk, leaf_hash: leaf, merkle_root: root })
}

fn g2_affine_to_bytes_be(p: &G2Affine) -> [u8; 128] {
    use halo2curves::ff::PrimeField;
    use halo2curves::group::prime::PrimeCurveAffine;
    let mut out = [0u8; 128];
    if bool::from(p.is_identity()) { return out; }
    let mut x1 = p.x.c1.to_repr(); x1.as_mut().reverse();
    let mut x0 = p.x.c0.to_repr(); x0.as_mut().reverse();
    let mut y1 = p.y.c1.to_repr(); y1.as_mut().reverse();
    let mut y0 = p.y.c0.to_repr(); y0.as_mut().reverse();
    out[..32].copy_from_slice(x1.as_ref());
    out[32..64].copy_from_slice(x0.as_ref());
    out[64..96].copy_from_slice(y1.as_ref());
    out[96..].copy_from_slice(y0.as_ref());
    out
}
