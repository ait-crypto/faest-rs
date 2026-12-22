//! Batch all-but-one vector commitments.
//!
//! Algorithm line references follow FAEST v3, Figures 5.3–5.5:
//! <https://faest.info/faest-spec-v3.0.pdf>

use core::{array, marker::PhantomData, ops::Mul};

#[cfg(not(feature = "std"))]
use alloc::{borrow::ToOwned, vec, vec::Vec};

use bitvec::{bitvec, slice::BitSlice};
use hybrid_array::{
    Array, ArraySize,
    typenum::{Prod, U2, U3, U4, U8, Unsigned},
};
use itertools::izip;

use crate::{
    parameter::{SecurityParameter, TauParameters},
    prg::{IV, PseudoRandomGenerator, Twk},
    prg8,
    prg8::Prg8Storage,
    random_oracles::{Hasher, Hasher4, RandomOracle},
    universal_hashing::LeafHasher,
    utils::{Reader, Reader4, Reader8},
};

type LeafCommitmentBytes<LC> =
    Array<u8, Prod<<LC as LeafCommit>::LambdaBytes, <LC as LeafCommit>::NLeafCommit>>;

#[derive(Clone, Debug, Default)]
pub(crate) struct BavcCommitResult<LambdaBytes, NLeafCommit>
where
    LambdaBytes: ArraySize + Mul<U2, Output: ArraySize> + Mul<NLeafCommit, Output: ArraySize>,
    NLeafCommit: ArraySize,
{
    pub com: Array<u8, Prod<LambdaBytes, U2>>,
    pub decom: BavcDecommitment<LambdaBytes, NLeafCommit>,
    pub seeds: Vec<Array<u8, LambdaBytes>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct BavcOpenResult<'a> {
    pub coms: Vec<&'a [u8]>,
    pub nodes: Vec<&'a [u8]>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct BavcReconstructResult<LambdaBytes>
where
    LambdaBytes: ArraySize + Mul<U2, Output: ArraySize>,
{
    pub com: Array<u8, Prod<LambdaBytes, U2>>,
    pub seeds: Vec<Array<u8, LambdaBytes>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct BavcDecommitment<LambdaBytes, NLeafCommit>
where
    LambdaBytes: ArraySize + Mul<NLeafCommit, Output: ArraySize>,
    NLeafCommit: ArraySize,
{
    keys: Vec<Array<u8, LambdaBytes>>,
    coms: Vec<Array<u8, Prod<LambdaBytes, NLeafCommit>>>,
}

pub(crate) trait LeafCommit {
    type LambdaBytes: SecurityParameter + Mul<Self::NLeafCommit, Output: ArraySize>;
    type PRG: PseudoRandomGenerator<KeySize = Self::LambdaBytes>;
    type NLeafCommit: ArraySize;
    type Context;
    type Expansion: ArraySize;

    fn init<RO: RandomOracle>(iv: &IV) -> Self::Context;

    #[allow(clippy::type_complexity)]
    fn commit(
        r: &Array<u8, Self::LambdaBytes>,
        iv: &IV,
        tweak: Twk,
        context: &Self::Context,
        output_seed: &mut Array<u8, Self::LambdaBytes>,
        output_com: &mut LeafCommitmentBytes<Self>,
    );

    #[allow(clippy::type_complexity)]
    fn commit_batch(
        seeds: [&Array<u8, Self::LambdaBytes>; 8],
        iv: &IV,
        tweak: Twk,
        context: &Self::Context,
        output_seeds: &mut [Array<u8, Self::LambdaBytes>; 8],
        output_coms: &mut [LeafCommitmentBytes<Self>; 8],
    );
}

pub(crate) struct LeafCommitment<PRG, LH>(PhantomData<(PRG, LH)>);

impl<PRG, LH> LeafCommit for LeafCommitment<PRG, LH>
where
    PRG: PseudoRandomGenerator<KeySize = LH::LambdaBytes>,
    LH: LeafHasher,
{
    type LambdaBytes = LH::LambdaBytes;
    type PRG = PRG;
    type NLeafCommit = U3;
    type Context = Array<u8, Prod<LH::LambdaBytes, U3>>;
    type Expansion = Prod<LH::LambdaBytes, U4>;

    fn init<RO: RandomOracle>(iv: &IV) -> Self::Context {
        let mut hasher = RO::h0_init();
        hasher.update(iv);
        hasher.finish().read_into()
    }

    fn commit(
        r: &Array<u8, Self::LambdaBytes>,
        iv: &IV,
        tweak: Twk,
        context: &Self::Context,
        output_seed: &mut Array<u8, Self::LambdaBytes>,
        output_com: &mut LeafCommitmentBytes<Self>,
    ) {
        let mut x = Array::default();
        PRG::expand_leaf::<U4>(r, iv, tweak, &mut x);
        *output_com = <LH as LeafHasher>::hash(context, &x);
        output_seed.copy_from_slice(&x[..Self::LambdaBytes::USIZE]);
    }

    #[allow(clippy::type_complexity)]
    fn commit_batch(
        seeds: [&Array<u8, Self::LambdaBytes>; 8],
        iv: &IV,
        tweak: Twk,
        context: &Self::Context,
        output_seeds: &mut [Array<u8, Self::LambdaBytes>; 8],
        output_coms: &mut [LeafCommitmentBytes<Self>; 8],
    ) {
        let expanded = {
            // TODO: eventually create a wrapper for Prg8 with owned storage
            let mut storage = Prg8Storage::new();
            Self::PRG::new_prg8(&mut storage, seeds, iv, [tweak; 8], 0xff)
                .read_into::<Self::Expansion>()
        };
        for lane in 0..8 {
            output_coms[lane] = <LH as LeafHasher>::hash(context, &expanded[lane]);
            output_seeds[lane].copy_from_slice(&expanded[lane][..Self::LambdaBytes::USIZE]);
        }
    }
}

pub(crate) struct LeafCommitmentEm<PRG>(PhantomData<PRG>);

impl<PRG> LeafCommit for LeafCommitmentEm<PRG>
where
    PRG: PseudoRandomGenerator,
    PRG::KeySize:
        Mul<U2, Output: ArraySize> + Mul<U3, Output: ArraySize> + Mul<U8, Output: ArraySize>,
{
    type LambdaBytes = PRG::KeySize;
    type PRG = PRG;
    type NLeafCommit = U2;
    type Context = ();
    type Expansion = Prod<PRG::KeySize, U2>;

    fn init<RO: RandomOracle>(_iv: &IV) -> Self::Context {}

    fn commit(
        r: &Array<u8, Self::LambdaBytes>,
        iv: &IV,
        tweak: Twk,
        _context: &Self::Context,
        output_seed: &mut Array<u8, Self::LambdaBytes>,
        output_com: &mut LeafCommitmentBytes<Self>,
    ) {
        PRG::expand_leaf::<U2>(r, iv, tweak, output_com);
        output_seed.copy_from_slice(r);
    }

    fn commit_batch(
        seeds: [&Array<u8, Self::LambdaBytes>; 8],
        iv: &IV,
        tweak: Twk,
        _context: &Self::Context,
        output_seeds: &mut [Array<u8, Self::LambdaBytes>; 8],
        output_coms: &mut [Array<u8, Self::Expansion>; 8],
    ) {
        let mut storage = Prg8Storage::new();
        PRG::new_prg8(&mut storage, seeds, iv, [tweak; 8], 0xff)
            .read(output_coms.each_mut().map(Array::as_mut_slice));
        for (seed, output) in seeds.into_iter().zip(output_seeds) {
            *output = seed.to_owned();
        }
    }
}

fn construct_keys<PRG, TAU>(r: &Array<u8, PRG::KeySize>, iv: &IV) -> Vec<Array<u8, PRG::KeySize>>
where
    PRG: PseudoRandomGenerator,
    TAU: TauParameters,
{
    // BAVC.Commit, lines 3–5
    let mut keys = vec![Array::default(); 2 * TAU::L - 1];
    keys[0].copy_from_slice(r);

    let parent_end = TAU::L - 1;
    let batch_start = if prg8::batch_available() {
        7
    } else {
        parent_end
    };
    for i in 0..batch_start {
        expand_node::<PRG>(&mut keys, i, iv);
    }

    // L is a multiple of eight so after first three level every batch fits within one level
    for first in (batch_start..parent_end).step_by(8) {
        expand_batch::<PRG>(&mut keys, array::from_fn(|lane| first + lane), iv);
    }

    keys
}

fn reconstruct_keys<PRG, TAU>(
    s: &mut BitSlice,
    decom_keys: &[&[u8]],
    i_delta: &Array<u16, TAU::Tau>,
    iv: &IV,
) -> Option<Vec<Array<u8, PRG::KeySize>>>
where
    PRG: PseudoRandomGenerator,
    TAU: TauParameters,
{
    // BAVC.Reconstruct, lines 6–9
    for i in 0..TAU::Tau::USIZE {
        let alpha = TAU::pos_in_tree(i, i_delta[i] as usize);
        s.set(alpha, true);
    }

    // BAVC.Reconstruct, lines 11–19
    let mut keys = vec![Array::default(); 2 * TAU::L - 1];
    let mut decom_iter = decom_keys.iter();
    for i in (0..TAU::L - 1).rev() {
        let (left_child, right_child) = (s[2 * i + 1], s[2 * i + 2]);

        if left_child | right_child {
            s.set(i, true);
        }

        if left_child ^ right_child {
            let key = decom_iter.next()?;
            let alpha = 2 * i + 1 + (left_child as usize);
            keys[alpha].copy_from_slice(key);
        }
    }

    // BAVC.Reconstruct, lines 20–21
    for &pad in decom_iter {
        if pad.iter().any(|&x| x != 0) {
            return None;
        }
    }

    // BAVC.Reconstruct, lines 23–25
    let parent_end = TAU::L - 1;
    let mut start = if prg8::batch_available() {
        7
    } else {
        parent_end
    };

    for i in (0..start).filter(|&i| !s[i]) {
        expand_node::<PRG>(&mut keys, i, iv);
    }

    let mut end = 2 * start + 1;
    while start < parent_end {
        let mut indices = [0; 8];
        let mut count = 0;
        for i in (start..end.min(parent_end)).filter(|&i| !s[i]) {
            indices[count] = i;
            count += 1;
            if count == indices.len() {
                expand_batch::<PRG>(&mut keys, indices, iv);
                count = 0;
            }
        }

        // Skipping hidden parents can leave a partial batch
        for &i in &indices[..count] {
            expand_node::<PRG>(&mut keys, i, iv);
        }
        start = end;
        end = 2 * end + 1;
    }

    Some(keys)
}

fn expand_node<PRG: PseudoRandomGenerator>(
    keys: &mut [Array<u8, PRG::KeySize>],
    i: usize,
    iv: &IV,
) {
    let (parents, children) = keys.split_at_mut(2 * i + 1);
    let siblings = Array::slice_as_flattened_mut(&mut children[..2]);
    // SAFETY: each sibling has size PRG::KeySize
    PRG::expand_leaf::<U2>(&parents[i], iv, i as Twk, siblings.try_into().unwrap());
}

/// Expands eight parents at the same depth.
fn expand_batch<PRG: PseudoRandomGenerator>(
    keys: &mut [Array<u8, PRG::KeySize>],
    indices: [usize; 8],
    iv: &IV,
) {
    let mut storage = Prg8Storage::new();
    let mut prg = PRG::new_prg8(
        &mut storage,
        indices.map(|i| &keys[i]),
        iv,
        indices.map(|i| i as Twk),
        0xff,
    );
    let mut children: [Array<u8, Prod<PRG::KeySize, U2>>; 8] = Default::default();
    prg.read(children.each_mut().map(Array::as_mut_slice));
    for (i, pair) in indices.into_iter().zip(&children) {
        let (left, right) = pair.split_at(PRG::KeySize::USIZE);
        keys[2 * i + 1].copy_from_slice(left);
        keys[2 * i + 2].copy_from_slice(right);
    }
}

fn mark_nodes<TAU>(s: &mut BitSlice, i_delta: &Array<u16, TAU::Tau>) -> Option<u32>
where
    TAU: TauParameters,
{
    // BAVC.Open, lines 6–15
    let mut n_h = 0;
    for i in 0..TAU::Tau::USIZE {
        let mut alpha = TAU::pos_in_tree(i, i_delta[i] as usize);
        s.set(alpha, true);
        n_h += 1;
        while alpha > 0 && !s.replace((alpha - 1) / 2, true) {
            alpha = (alpha - 1) / 2;
            n_h += 1;
        }
    }

    // BAVC.Open, lines 16–17
    if n_h - 2 * TAU::Tau::U32 + 1 > TAU::Topen::U32 {
        None
    } else {
        Some(n_h)
    }
}

fn construct_nodes<'a, LambdaBytes, TAU>(
    keys: &'a [Array<u8, LambdaBytes>],
    s: &BitSlice,
) -> Vec<&'a [u8]>
where
    LambdaBytes: ArraySize,
    TAU: TauParameters,
{
    // BAVC.Open, lines 19–22
    (0..TAU::L - 1)
        .rev()
        .filter_map(|i| {
            let (left_child, right_child) = (s.get(2 * i + 1)?, s.get(2 * i + 2)?);

            if *left_child ^ *right_child {
                let alpha = 2 * i + 1 + (*left_child as usize);
                return Some(keys[alpha].as_ref());
            }
            None
        })
        .collect()
}

pub(crate) trait BatchVectorCommitment {
    type PRG: PseudoRandomGenerator<KeySize = Self::LambdaBytes>;
    type TAU: TauParameters<Tau = Self::Tau>;
    type RO: RandomOracle;

    type Lambda: ArraySize;
    type LambdaBytes: ArraySize
        + Mul<U2, Output = Self::LambdaBytesTimes2>
        + Mul<U3, Output = Self::LambdaBytesTimes3>
        + Mul<U8, Output = Self::Lambda>
        + Mul<Self::NLeafCommit, Output: ArraySize>;
    type LambdaBytesTimes2: ArraySize;
    type LambdaBytesTimes3: ArraySize;
    type Tau: ArraySize;
    const L: usize;
    type LC: LeafCommit<
            PRG = Self::PRG,
            LambdaBytes = Self::LambdaBytes,
            NLeafCommit = Self::NLeafCommit,
        >;
    type NLeafCommit: ArraySize;
    type Topen: ArraySize;

    fn commit(
        r: &Array<u8, Self::LambdaBytes>,
        iv: &IV,
    ) -> BavcCommitResult<Self::LambdaBytes, Self::NLeafCommit>;

    fn open<'a>(
        decom: &'a BavcDecommitment<Self::LambdaBytes, Self::NLeafCommit>,
        i_delta: &Array<u16, Self::Tau>,
    ) -> Option<BavcOpenResult<'a>>;

    fn reconstruct(
        decom_i: &BavcOpenResult,
        i_delta: &Array<u16, Self::Tau>,
        iv: &IV,
    ) -> Option<BavcReconstructResult<Self::LambdaBytes>>;
}

pub(crate) struct Bavc<RO, LC, TAU>(PhantomData<(RO, LC, TAU)>);

impl<RO: RandomOracle, LC: LeafCommit, TAU> Bavc<RO, LC, TAU> {
    #[allow(clippy::type_complexity)]
    #[inline]
    fn hash_tree_group(
        coms: &[Array<u8, Prod<LC::LambdaBytes, LC::NLeafCommit>>],
        leaves_per_tree: usize,
        com_hasher: &mut RO::Hasher<1>,
    ) {
        // parallel hashing of 4 tree leafs
        let mut batches = coms.chunks_exact(4 * leaves_per_tree);
        for batch in &mut batches {
            Self::hash_tree_batch(RO::h1_init_x4(), batch, leaves_per_tree, 4, com_hasher);
        }

        // with SIMD support, parallel hashing of remaining trees (if multiple)
        let tail = batches.remainder();
        if RO::simd_available() && tail.len() / leaves_per_tree >= 2 {
            Self::hash_tree_batch(
                RO::h1_init_x4(),
                tail,
                leaves_per_tree,
                tail.len() / leaves_per_tree,
                com_hasher,
            );
        } else {
            // lines 13-14, sequential hashing
            for tree in tail.chunks_exact(leaves_per_tree) {
                let mut h = RO::h1_init();
                for com in tree {
                    h.update(com);
                }
                com_hasher.update(&h.finish().read_into::<Prod<LC::LambdaBytes, U2>>());
            }
        }
    }

    #[allow(clippy::type_complexity)]
    #[inline(always)]
    fn hash_tree_batch(
        mut h: RO::Hasher4<1>,
        coms: &[Array<u8, Prod<LC::LambdaBytes, LC::NLeafCommit>>],
        leaves_per_tree: usize,
        tree_count: usize,
        com_hasher: &mut RO::Hasher<1>,
    ) {
        // Spare lanes (if any) repeat the first tree and their digests are discarded
        let [tree0, tree1, tree2, tree3] = array::from_fn(|lane| {
            let start = if lane < tree_count {
                lane * leaves_per_tree
            } else {
                0
            };
            &coms[start..start + leaves_per_tree]
        });
        for (leaf0, leaf1, leaf2, leaf3) in izip!(tree0, tree1, tree2, tree3) {
            h.update([
                leaf0.as_slice(),
                leaf1.as_slice(),
                leaf2.as_slice(),
                leaf3.as_slice(),
            ]);
        }

        let digests = h.finish().read_into::<Prod<LC::LambdaBytes, U2>>();

        // line 14
        for digest in &digests[..tree_count] {
            com_hasher.update(digest);
        }
    }
}

impl<RO, LC, TAU> BatchVectorCommitment for Bavc<RO, LC, TAU>
where
    RO: RandomOracle,
    LC: LeafCommit,
    TAU: TauParameters,
{
    type RO = RO;
    type Lambda = Prod<LC::LambdaBytes, U8>;
    type LambdaBytes = LC::LambdaBytes;
    type LambdaBytesTimes2 = Prod<LC::LambdaBytes, U2>;
    type LambdaBytesTimes3 = Prod<LC::LambdaBytes, U3>;
    type LC = LC;
    type TAU = TAU;
    type Tau = TAU::Tau;
    const L: usize = TAU::L;
    type PRG = LC::PRG;
    type Topen = TAU::Topen;
    type NLeafCommit = LC::NLeafCommit;

    fn commit(
        r: &Array<u8, Self::LambdaBytes>,
        iv: &IV,
    ) -> BavcCommitResult<Self::LambdaBytes, Self::NLeafCommit> {
        // lines 1–2: initialize uhash (placeholder for FAEST-EM)
        let uhash = LC::init::<RO>(iv);

        // lines 3–5
        let keys = construct_keys::<LC::PRG, TAU>(r, iv);

        let mut com_hasher = RO::h1_init();
        let mut seeds = vec![Array::default(); Self::L];
        let mut coms = vec![Array::default(); Self::L];

        // lines 6–12
        for i in 0..TAU::Tau::USIZE {
            let n_i = TAU::bavc_max_node_index(i);
            let tweak = i as Twk + Self::L as Twk - 1;
            let offset = TAU::bavc_index_offset(i);
            let output_seeds = &mut seeds[offset..offset + n_i];
            let output_coms = &mut coms[offset..offset + n_i];

            if prg8::batch_available() {
                // Each FAEST tree has a multiple of eight leaves
                let (seed_batches, _) = output_seeds.as_chunks_mut::<8>();
                let (com_batches, _) = output_coms.as_chunks_mut::<8>();
                for (j, output_seeds, output_coms) in
                    izip!((0..n_i).step_by(8), seed_batches, com_batches)
                {
                    let leaves = array::from_fn(|lane| &keys[TAU::pos_in_tree(i, j + lane)]);
                    Self::LC::commit_batch(leaves, iv, tweak, &uhash, output_seeds, output_coms);
                }
            } else {
                for (j, (output_seed, output_com)) in
                    output_seeds.iter_mut().zip(output_coms).enumerate()
                {
                    let alpha = TAU::pos_in_tree(i, j);
                    Self::LC::commit(&keys[alpha], iv, tweak, &uhash, output_seed, output_com);
                }
            }
        }

        // line 13
        let large_tree_leaves = 1 << TAU::K::USIZE;
        let (large_trees, small_trees) = coms.split_at(TAU::bavc_index_offset(TAU::Tau1::USIZE));
        Self::hash_tree_group(large_trees, large_tree_leaves, &mut com_hasher);
        Self::hash_tree_group(small_trees, large_tree_leaves / 2, &mut com_hasher);

        // lines 14–16
        let decom = BavcDecommitment { keys, coms };
        let com = com_hasher.finish().read_into();

        BavcCommitResult { com, decom, seeds }
    }

    fn open<'a>(
        decom: &'a BavcDecommitment<Self::LambdaBytes, Self::NLeafCommit>,
        i_delta: &Array<u16, TAU::Tau>,
    ) -> Option<BavcOpenResult<'a>> {
        // line 5
        let mut s = bitvec![0; 2 * TAU::L - 1];

        // lines 6–17
        mark_nodes::<TAU>(&mut s, i_delta)?;

        // lines 19–22
        let nodes = construct_nodes::<Self::LambdaBytes, TAU>(&decom.keys, &s);

        // skip line 23: as we know expected nodes len we can keep the 0s-pad implicit

        // line 3
        let coms = (0..TAU::Tau::USIZE)
            .map(|i| decom.coms[TAU::bavc_index_offset(i) + i_delta[i] as usize].as_slice())
            .collect();

        Some(BavcOpenResult { coms, nodes })
    }

    fn reconstruct(
        decom_i: &BavcOpenResult,
        i_delta: &Array<u16, TAU::Tau>,
        iv: &IV,
    ) -> Option<BavcReconstructResult<Self::LambdaBytes>> {
        // lines 2–3: recreate the per-IV leaf context
        let context = LC::init::<RO>(iv);

        // line 5
        let mut s = bitvec![0; 2 * TAU::L - 1];

        // lines 6–25
        let keys = reconstruct_keys::<LC::PRG, TAU>(&mut s, &decom_i.nodes, i_delta, iv)?;

        // lines 26–28
        let mut h1_com_hasher = RO::h1_init();
        let mut seeds = vec![Array::default(); TAU::L - TAU::Tau::USIZE];
        let batch_available = prg8::batch_available();
        let block_size = if batch_available { 8 } else { 1 };

        let mut reconstruct_block = |tree: usize,
                                     first_leaf: usize,
                                     commitments: &mut [LeafCommitmentBytes<LC>; 8]|
         -> Option<()> {
            let hidden = i_delta[tree] as usize;
            let leaf_range = first_leaf..first_leaf + block_size;
            let tweak = tree as Twk + TAU::L as Twk - 1;
            // Each preceding tree and, after the hidden leaf, this tree omit one seed.
            let seed_offset =
                TAU::bavc_index_offset(tree) - tree + first_leaf - usize::from(first_leaf > hidden);
            let output_seeds = &mut seeds[seed_offset..];

            if batch_available && !leaf_range.contains(&hidden) {
                let leaf_keys =
                    array::from_fn(|lane| &keys[TAU::pos_in_tree(tree, first_leaf + lane)]);
                Self::LC::commit_batch(
                    leaf_keys,
                    iv,
                    tweak,
                    &context,
                    output_seeds.first_chunk_mut::<8>().unwrap(),
                    commitments,
                );
            } else {
                let mut output_seeds = output_seeds.iter_mut();
                for (leaf, commitment) in leaf_range.zip(&mut commitments[..block_size]) {
                    if leaf == hidden {
                        *commitment = Array::try_from(*decom_i.coms.get(tree)?).ok()?;
                    } else {
                        let alpha = TAU::pos_in_tree(tree, leaf);
                        Self::LC::commit(
                            &keys[alpha],
                            iv,
                            tweak,
                            &context,
                            output_seeds.next().unwrap(),
                            commitment,
                        );
                    }
                }
            }
            Some(())
        };

        let mut i = 0;
        while i < TAU::Tau::USIZE {
            let n = TAU::bavc_max_node_index(i);
            if i + 3 < TAU::Tau::USIZE && TAU::bavc_max_node_index(i + 3) == n {
                let mut h = RO::h1_init_x4();
                let mut commitments: [[_; 8]; 4] =
                    array::from_fn(|_| array::from_fn(|_| Array::default()));
                for first_leaf in (0..n).step_by(block_size) {
                    for (lane, tree_commitments) in commitments.iter_mut().enumerate() {
                        reconstruct_block(i + lane, first_leaf, tree_commitments)?;
                    }
                    for leaf in 0..block_size {
                        h.update(commitments.each_ref().map(|tree| tree[leaf].as_slice()));
                    }
                }
                let digests = h.finish().read_into::<Self::LambdaBytesTimes2>();
                for digest in digests {
                    h1_com_hasher.update(&digest);
                }
                i += 4;
            } else {
                let mut h = RO::h1_init();
                let mut commitments: [_; 8] = array::from_fn(|_| Array::default());
                for first_leaf in (0..n).step_by(block_size) {
                    reconstruct_block(i, first_leaf, &mut commitments)?;
                    for commitment in &commitments[..block_size] {
                        h.update(commitment);
                    }
                }
                h1_com_hasher.update(&h.finish().read_into::<Self::LambdaBytesTimes2>());
                i += 1;
            }
        }

        Some(BavcReconstructResult {
            com: h1_com_hasher.finish().read_into(),
            seeds,
        })
    }
}

#[cfg(test)]
#[path = "../tests/data/bavc_tvs.rs"]
mod test_vectors;

#[cfg(test)]
mod test {
    use super::*;

    fn benchmark_bavc<B: BatchVectorCommitment>(name: &str) {
        use std::hint::black_box;
        let r = Array::default();
        let iv = IV::default();
        let committed = B::commit(&r, &iv);
        let indices = Array::default();
        let opened = B::open(&committed.decom, &indices).unwrap();
        crate::bench_util::measure(&std::format!("{name}/commit"), || {
            black_box(B::commit(black_box(&r), &iv));
        });
        crate::bench_util::measure(&std::format!("{name}/reconstruct"), || {
            black_box(B::reconstruct(black_box(&opened), &indices, &iv));
        });
    }

    #[test]
    #[ignore = "component benchmark; run in release with fat LTO and fixed CPU affinity"]
    fn benchmark_bavc_integration() {
        use crate::fields::backend::{FieldBackend, build_default};

        macro_rules! run { ($($b:ty),*) => { $(benchmark_bavc::<$b>(stringify!($b));)* }; }
        match FieldBackend::select() {
            FieldBackend::BuildDefault => {
                use build_default::{GF128, GF192, GF256};
                run!(
                    BAVC128Fast<GF128>,
                    BAVC128Small<GF128>,
                    BAVC192Fast<GF192>,
                    BAVC192Small<GF192>,
                    BAVC256Fast<GF256>,
                    BAVC256Small<GF256>
                );
            }
            #[cfg(all(
                feature = "opt-simd",
                any(target_arch = "x86", target_arch = "x86_64"),
                not(all(target_feature = "avx2", target_feature = "pclmulqdq"))
            ))]
            FieldBackend::X86 => {
                use crate::fields::x86_simd_large_fields::{GF128, GF192, GF256};
                run!(
                    BAVC128Fast<GF128>,
                    BAVC128Small<GF128>,
                    BAVC192Fast<GF192>,
                    BAVC192Small<GF192>,
                    BAVC256Fast<GF256>,
                    BAVC256Small<GF256>
                );
            }
        }
        run!(
            BAVC128FastEM,
            BAVC128SmallEM,
            BAVC192FastEM,
            BAVC192SmallEM,
            BAVC256FastEM,
            BAVC256SmallEM
        );
    }

    use super::test_vectors::{
        BAVC_EM_VECTORS, BAVC_VECTORS, BavcVector, LEAF_COMMIT_EM_VECTORS, LEAF_COMMIT_VECTORS,
        Mode,
    };
    use hybrid_array::Array;

    use crate::{
        fields::{GF128, GF192, GF256},
        parameter::{
            BAVC128Fast, BAVC128FastEM, BAVC128Small, BAVC128SmallEM, BAVC192Fast, BAVC192FastEM,
            BAVC192Small, BAVC192SmallEM, BAVC256Fast, BAVC256FastEM, BAVC256Small, BAVC256SmallEM,
            Tau128Fast, Tau128FastEM, Tau128Small, Tau128SmallEM, Tau192Fast, Tau192FastEM,
            Tau192Small, Tau192SmallEM, Tau256Fast, Tau256FastEM, Tau256Small, Tau256SmallEM,
        },
        prg::{PRG128, PRG192, PRG256},
        universal_hashing::{LeafHasher128, LeafHasher192, LeafHasher256},
        utils::array_ref,
    };

    type Result<'a, LambdaBytes, NLeafCommit> = (
        // Commit
        BavcCommitResult<LambdaBytes, NLeafCommit>,
        // Open
        BavcOpenResult<'a>,
        // Reconstruct
        BavcReconstructResult<LambdaBytes>,
    );

    fn compare_expected_with_result<
        Lambda: ArraySize + Mul<NLeafCommit, Output: ArraySize> + Mul<U2, Output: ArraySize>,
        NLeafCommit: ArraySize,
        TAU: TauParameters,
    >(
        expected: &BavcVector,
        res: Result<'_, Lambda, NLeafCommit>,
    ) {
        let (
            BavcCommitResult { com, decom, seeds },
            decom_i,
            BavcReconstructResult {
                com: rec_h,
                seeds: rec_sd,
            },
        ) = res;

        let BavcDecommitment { keys, .. } = decom;

        let hashed_sd = hash_array(&seeds.iter().flat_map(|x| x.clone()).collect::<Vec<u8>>());
        let hashed_k = hash_array(&keys.iter().flat_map(|x| x.clone()).collect::<Vec<u8>>());

        // Check commitment
        assert_eq!(expected.h, com.as_slice());
        assert_eq!(expected.hashed_sd.as_slice(), hashed_sd.as_slice());
        assert_eq!(expected.hashed_k.as_slice(), hashed_k.as_slice());

        // Check decommitment
        let mut data_decom: Vec<u8> = decom_i
            .coms
            .into_iter()
            .flat_map(|v| v.to_vec())
            .chain(decom_i.nodes.into_iter().flat_map(|v| v.to_vec()))
            .collect::<Vec<u8>>();
        // As we skipped step 22 in BAVC::commit we need to pad accordingly before checking result
        let decom_size = NLeafCommit::USIZE * Lambda::USIZE * TAU::Tau::USIZE
            + TAU::Topen::USIZE * Lambda::USIZE;
        data_decom.resize_with(decom_size, Default::default);
        assert_eq!(
            expected.hashed_decom_i.as_slice(),
            hash_array(data_decom.as_slice())
        );

        // Check reconstruct
        let rec_sd: Vec<u8> = rec_sd.iter().flat_map(|b| b.clone()).collect();
        assert_eq!(expected.hashed_rec_sd.as_slice(), hash_array(&rec_sd));
        assert_eq!(expected.h, rec_h.as_slice());
    }

    fn hash_array(data: &[u8]) -> Vec<u8> {
        use shake::{
            Shake256,
            digest::{ExtendableOutput, Update, XofReader},
        };

        let mut hasher = Shake256::default();
        hasher.update(data);
        let mut reader = hasher.finalize_xof();
        let mut ret = [0u8; 64];

        reader.read(&mut ret);
        ret.to_vec()
    }

    #[test]
    fn leaf_commit_test() {
        for data in LEAF_COMMIT_VECTORS {
            let iv = array_ref(&data.iv);

            match data.lambda {
                128 => {
                    let (mut sd, mut com) = (Array::default(), Array::default());
                    LeafCommitment::<PRG128, LeafHasher128>::commit(
                        array_ref(data.key),
                        iv,
                        data.tweak,
                        array_ref(data.uhash),
                        &mut sd,
                        &mut com,
                    );
                    assert_eq!(sd.as_slice(), data.expected_sd);
                    assert_eq!(com.as_slice(), data.expected_com);
                }

                192 => {
                    let (mut sd, mut com) = (Array::default(), Array::default());
                    LeafCommitment::<PRG192, LeafHasher192>::commit(
                        array_ref(data.key),
                        iv,
                        data.tweak,
                        array_ref(data.uhash),
                        &mut sd,
                        &mut com,
                    );
                    assert_eq!(sd.as_slice(), data.expected_sd);
                    assert_eq!(com.as_slice(), data.expected_com);
                }

                256 => {
                    let (mut sd, mut com) = (Array::default(), Array::default());
                    LeafCommitment::<PRG256, LeafHasher256>::commit(
                        array_ref(data.key),
                        iv,
                        data.tweak,
                        array_ref(data.uhash),
                        &mut sd,
                        &mut com,
                    );
                    assert_eq!(sd.as_slice(), data.expected_sd);
                    assert_eq!(com.as_slice(), data.expected_com);
                }

                _ => panic!("Invalid lambda"),
            }
        }
    }

    #[test]
    fn leaf_commit_em_test() {
        for data in LEAF_COMMIT_EM_VECTORS {
            let iv = array_ref(&data.iv);

            match data.lambda {
                128 => {
                    let (mut sd, mut com) = (Array::default(), Array::default());
                    LeafCommitmentEm::<PRG128>::commit(
                        array_ref(data.key),
                        iv,
                        data.tweak,
                        &(),
                        &mut sd,
                        &mut com,
                    );
                    assert_eq!(sd.as_slice(), data.expected_sd);
                    assert_eq!(com.as_slice(), data.expected_com);
                }

                192 => {
                    let (mut sd, mut com) = (Array::default(), Array::default());
                    LeafCommitmentEm::<PRG192>::commit(
                        array_ref(data.key),
                        iv,
                        data.tweak,
                        &(),
                        &mut sd,
                        &mut com,
                    );
                    assert_eq!(sd.as_slice(), data.expected_sd);
                    assert_eq!(com.as_slice(), data.expected_com);
                }

                256 => {
                    let (mut sd, mut com) = (Array::default(), Array::default());
                    LeafCommitmentEm::<PRG256>::commit(
                        array_ref(data.key),
                        iv,
                        data.tweak,
                        &(),
                        &mut sd,
                        &mut com,
                    );
                    assert_eq!(sd.as_slice(), data.expected_sd);
                    assert_eq!(com.as_slice(), data.expected_com);
                }

                _ => panic!("Invalid lambda"),
            }
        }
    }

    #[test]
    fn bavc_test() {
        let r: Array<u8, _> = Array([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ]);

        let iv = IV::default();

        for data in BAVC_VECTORS {
            match data.lambda {
                128 => {
                    let r = array_ref(&r[..16]);

                    if data.mode == Mode::Small {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC128Small::<GF128>::commit(r, &iv);

                        let res_open =
                            BAVC128Small::<GF128>::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC128Small::<GF128>::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau128Small>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    } else {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC128Fast::<GF128>::commit(r, &iv);

                        let res_open =
                            BAVC128Fast::<GF128>::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC128Fast::<GF128>::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau128Fast>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    }
                }
                192 => {
                    let r = array_ref(&r[..24]);

                    if data.mode == Mode::Small {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC192Small::<GF192>::commit(r, &iv);

                        let res_open =
                            BAVC192Small::<GF192>::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC192Small::<GF192>::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau192Small>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    } else {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC192Fast::<GF192>::commit(r, &iv);

                        let res_open =
                            BAVC192Fast::<GF192>::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC192Fast::<GF192>::reconstruct(&res_open, i_delta, &iv).unwrap();
                        compare_expected_with_result::<_, _, Tau192Fast>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    }
                }

                _ => {
                    if data.mode == Mode::Small {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC256Small::<GF256>::commit(&r, &iv);

                        let res_open =
                            BAVC256Small::<GF256>::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC256Small::<GF256>::reconstruct(&res_open, i_delta, &iv).unwrap();
                        compare_expected_with_result::<_, _, Tau256Small>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    } else {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC256Fast::<GF256>::commit(&r, &iv);

                        let res_open =
                            BAVC256Fast::<GF256>::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC256Fast::<GF256>::reconstruct(&res_open, i_delta, &iv).unwrap();
                        compare_expected_with_result::<_, _, Tau256Fast>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn bavc_em_test() {
        let r: Array<u8, _> = Array([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ]);

        let iv = IV::default();

        for data in BAVC_EM_VECTORS {
            match data.lambda {
                128 => {
                    let r = array_ref(&r[..16]);

                    if data.mode == Mode::Small {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC128SmallEM::commit(r, &iv);

                        let res_open = BAVC128SmallEM::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC128SmallEM::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau128SmallEM>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    } else {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC128FastEM::commit(r, &iv);

                        let res_open = BAVC128FastEM::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC128FastEM::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau128FastEM>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    }
                }
                192 => {
                    let r = array_ref(&r[..24]);

                    if data.mode == Mode::Small {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC192SmallEM::commit(r, &iv);

                        let res_open = BAVC192SmallEM::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC192SmallEM::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau192SmallEM>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    } else {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC192FastEM::commit(r, &iv);

                        let res_open = BAVC192FastEM::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC192FastEM::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau192FastEM>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    }
                }
                _ => {
                    if data.mode == Mode::Small {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC256SmallEM::commit(&r, &iv);

                        let res_open = BAVC256SmallEM::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC256SmallEM::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau256SmallEM>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    } else {
                        let i_delta = array_ref(data.i_delta);

                        let res_commit = BAVC256FastEM::commit(&r, &iv);

                        let res_open = BAVC256FastEM::open(&res_commit.decom, i_delta).unwrap();

                        let res_reconstruct =
                            BAVC256FastEM::reconstruct(&res_open, i_delta, &iv).unwrap();

                        compare_expected_with_result::<_, _, Tau256FastEM>(
                            data,
                            (res_commit.clone(), res_open, res_reconstruct),
                        );
                    }
                }
            }
        }
    }
}
