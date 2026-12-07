#![forbid(unsafe_code)]

//! Independent PQSB SegWit-Pin & Unpinned lock construction, exact arrangement DP,
//! witness assembly, and multi-threaded midstate solver.

use pqsb_bitcoin_script::{MAX_OPS, build_pqsb_p2wsh_script, codeseparator_offsets, count_ops};
use pqsb_core::{
    PQSB_FIXED_R, SECP256K1_HALF_N, SECP256K1_N, SIGHASH_ALL, SecpPoint, U256, der_scalar_bounds,
    derive_witness_items, ecdsa_sign_rfc6979, encode_der_sig, hash160, predicate_sign_of, sha256,
    sha256_midstate_prefix, sha256d_from_midstate,
};
use pqsb_serialization::encode_script_num;
use pqsb_transaction::{BitcoinTx, LOCKTIME_PQSB_BASE, SEQ_NO_RELATIVE_TIMELOCK};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroize;

pub fn picks_and_pins(n: usize, k: usize, entries: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    let mut pool: Vec<usize> = (0..n).collect();
    let mut idxs = Vec::with_capacity(entries.len());
    let mut tags = Vec::with_capacity(k);
    for (i, &e) in entries.iter().enumerate() {
        let pos = pool.iter().position(|&x| x == e)?;
        pool.remove(pos);
        idxs.push(pos);
        if i < k {
            let pin_pos = pos + i;
            if pin_pos >= pool.len() || entries[i + 1..].contains(&pool[pin_pos]) {
                return None;
            }
            tags.push(pool.remove(pin_pos));
        }
    }
    Some((idxs, tags))
}

fn factorial(n: usize) -> usize {
    (1..=n).product()
}

/// Exact memoized DP counting how many forger permutations pass all `k` pins
/// given exposed `gates` and exposed `tags`. Matches `p2wsh_pins.arrangements`.
pub fn count_arrangements(n: usize, h: usize, k: usize, gates: &[usize], tags: &[usize]) -> usize {
    assert_eq!(gates.len(), h);
    assert_eq!(tags.len(), k);
    let mut g_mask: u128 = 0;
    for &g in gates {
        assert!(g < 128);
        g_mask |= 1u128 << g;
    }
    let mut t_mask: u128 = 0;
    for &t in tags {
        assert!(t < 128);
        t_mask |= 1u128 << t;
    }

    struct DpCfg {
        n: usize,
        h: usize,
        k: usize,
        g_mask: u128,
        t_mask: u128,
    }

    fn go(
        cfg: &DpCfg,
        used: u128,
        shown: u128,
        depth: usize,
        memo: &mut HashMap<(u128, u128), usize>,
    ) -> usize {
        if depth == cfg.k {
            return factorial(cfg.h - cfg.k);
        }
        if let Some(&v) = memo.get(&(used, shown)) {
            return v;
        }
        let gone = used | shown;
        let mut total = 0usize;
        let rem_gates = cfg.g_mask & !used;
        for g in 0..cfg.n {
            if ((rem_gates >> g) & 1) == 0 {
                continue;
            }
            let mut at = g + 1;
            let mut skip = depth;
            while at < cfg.n && (((gone >> at) & 1) != 0 || skip > 0) {
                if ((gone >> at) & 1) == 0 {
                    skip -= 1;
                }
                at += 1;
            }
            if at < cfg.n && (((cfg.t_mask & !shown) >> at) & 1) != 0 {
                total += go(
                    cfg,
                    used | (1u128 << g),
                    shown | (1u128 << at),
                    depth + 1,
                    memo,
                );
            }
        }
        memo.insert((used, shown), total);
        total
    }

    let cfg = DpCfg {
        n,
        h,
        k,
        g_mask,
        t_mask,
    };
    let mut memo = HashMap::new();
    go(&cfg, 0, 0, 0, &mut memo)
}

pub struct PqsbPinLock {
    pub scalars: Vec<U256>,
    ordinary_sk: U256,
    pub ordinary_pk: [u8; 33],
    pub limits: Vec<usize>,
    pub pins_k: usize,
    pub cutoff: usize,
    pub openings: Vec<Vec<u8>>,
    pub commitments: Vec<[u8; 20]>,
    pub tags: Vec<[u8; 32]>,
    pub witness_script: Vec<u8>,
    pub codesep_offsets: Vec<usize>,
    // Sorted `(signed_val, entry_idx, sign_e)` table for fast O(log N) binary lookup
    signed_table: Vec<(U256, usize, i8)>,
}

impl Drop for PqsbPinLock {
    fn drop(&mut self) {
        self.scalars.zeroize();
        self.ordinary_sk.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqsbSolveResult {
    pub locktime: u32,
    pub sequence: u32,
    pub tries_evaluated: u64,
    pub arrangements_exposed: usize,
    pub selected_entries: Vec<(usize, i8)>,
    pub vsize: usize,
}

/// Deterministic cell-separated scalar generation from `master_seed` matching PQSB setup rules.
fn deterministic_scalar_256(seed: &[u8; 32], label: &[u8], idx: u64) -> U256 {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-PQSB-KEYGEN-V1");
    h.update(seed);
    h.update(label);
    h.update(idx.to_le_bytes());
    let dig: [u8; 32] = h.finalize().into();
    U256::from_be_bytes(dig)
}

impl PqsbPinLock {
    /// Generates a verified PQSB P2WSH lock with cell-disjoint windows (`gap > 2*L`) from `seed`.
    pub fn from_seed(
        seed: [u8; 32],
        limits: Vec<usize>,
        n_comms: usize,
        pins_k: usize,
    ) -> Result<Self, String> {
        let max_d = *limits.iter().max().ok_or("empty limits")?;
        let (_, big_l) = der_scalar_bounds(max_d).map_err(|e| e.to_string())?;

        // Partition (L+1 .. (N-1)/2 - L) cleanly by dividing high limb / uniform deterministic stride
        let lo = U256::add_raw(big_l, U256::ONE).0;
        let hi = U256::sub_raw(SECP256K1_HALF_N, big_l).0;
        if hi <= lo {
            return Err("invalid scalar interval".into());
        }
        let span = U256::sub_raw(hi, lo).0;
        let width_top = span.0[3].saturating_sub(1) / (n_comms as u64);
        let two_l = big_l.shl1().0;
        let margin_top = two_l.0[3].saturating_add(2);
        if width_top <= margin_top {
            return Err("cell width below 2*L separation threshold".into());
        }

        // Fisher-Yates permutation using seed
        let mut order: Vec<usize> = (0..n_comms).collect();
        for i in (1..n_comms).rev() {
            let r = deterministic_scalar_256(&seed, b"SHUF", i as u64).0[0] as usize;
            order.swap(i, r % (i + 1));
        }

        // Restrict each cell offset so adjacent cells keep gap >= margin_top * 2^192 > 2 * L
        let spread_top = width_top - margin_top;
        let mut scalars = Vec::with_capacity(n_comms);
        for &c in &order {
            let mut rnd = deterministic_scalar_256(&seed, b"SCALAR", c as u64);
            let offset_top = rnd.0[3] % spread_top;
            rnd.0[3] = lo.0[3] + 1 + (c as u64) * width_top + offset_top;
            scalars.push(rnd);
        }

        let sk_raw = deterministic_scalar_256(&seed, b"COKEY", 0).reduce_mod_n();
        let ordinary_sk = if sk_raw == U256::ZERO {
            U256::ONE
        } else {
            sk_raw
        };
        Self::new(scalars, ordinary_sk, limits, pins_k)
    }

    pub fn new(
        scalars: Vec<U256>,
        ordinary_sk: U256,
        limits: Vec<usize>,
        pins_k: usize,
    ) -> Result<Self, String> {
        let n = scalars.len();
        let h = limits.len();
        let openings: Vec<Vec<u8>> = scalars
            .iter()
            .map(|&s| encode_der_sig(PQSB_FIXED_R, s, SIGHASH_ALL))
            .collect();
        let tags: Vec<[u8; 32]> = openings.iter().map(|o| sha256(o)).collect();
        let commitments: Vec<[u8; 20]> = openings.iter().map(|o| hash160(o)).collect();
        let unique_coms: BTreeSet<[u8; 20]> = commitments.iter().copied().collect();
        if unique_coms.len() != n {
            return Err("duplicate scalar commitment detected".into());
        }

        let max_d = *limits.iter().max().ok_or("empty limits")?;
        let (_, big_l) = der_scalar_bounds(max_d).map_err(|e| e.to_string())?;
        let two_l = big_l.shl1().0;
        let mut all_signed: Vec<U256> = Vec::with_capacity(2 * n);
        let mut signed_table: Vec<(U256, usize, i8)> = Vec::with_capacity(2 * n);
        for (j, &s) in scalars.iter().enumerate() {
            if s <= big_l || s > SECP256K1_HALF_N {
                return Err("scalar outside L < s <= (q-1)/2".into());
            }
            all_signed.push(s);
            all_signed.push(SECP256K1_N.sub_mod_n(s));
            signed_table.push((s, j, 1));
            signed_table.push((SECP256K1_N.sub_mod_n(s), j, -1));
        }
        all_signed.sort();
        for w in all_signed.windows(2) {
            if U256::sub_raw(w[1], w[0]).0 <= two_l {
                return Err("overlapping scalar acceptance windows".into());
            }
        }
        let wrap_gap = U256::sub_raw(
            U256::add_raw(all_signed[0], SECP256K1_N).0,
            *all_signed.last().unwrap(),
        )
        .0;
        if wrap_gap <= two_l {
            return Err("wraparound window overlap".into());
        }
        signed_table.sort_by_key(|a| a.0);

        let ordinary_pk = SecpPoint::generator()
            .mul_scalar(ordinary_sk)
            .to_compressed()
            .ok_or("invalid ordinary key")?;
        let witness_script = build_pqsb_p2wsh_script(&commitments, &ordinary_pk, &limits, pins_k)
            .map_err(|e| e.to_string())?;
        let ops = count_ops(&witness_script).map_err(|e| e.to_string())?;
        if ops > MAX_OPS {
            return Err(format!("script exceeds 201 ops ({ops})"));
        }
        let mut codesep_offsets = vec![0usize];
        codesep_offsets.extend(codeseparator_offsets(&witness_script).map_err(|e| e.to_string())?);
        if codesep_offsets.len() != h + 1 {
            return Err("unexpected OP_CODESEPARATOR count".into());
        }

        let cutoff = factorial(h - pins_k);
        Ok(Self {
            scalars,
            ordinary_sk,
            ordinary_pk,
            limits,
            pins_k,
            cutoff,
            openings,
            commitments,
            tags,
            witness_script,
            codesep_offsets,
            signed_table,
        })
    }

    pub fn digests(&self, tx: &BitcoinTx, amount_sat: i64) -> Result<Vec<[u8; 32]>, String> {
        let mut out = Vec::with_capacity(self.codesep_offsets.len());
        for &off in &self.codesep_offsets {
            out.push(
                tx.bip143_digest(
                    0,
                    &self.witness_script[off..],
                    amount_sat,
                    SIGHASH_ALL as u32,
                )
                .map_err(|e| e.to_string())?,
            );
        }
        Ok(out)
    }

    pub fn matches_position(&self, z0: [u8; 32], z1: [u8; 32], d_bytes: usize) -> Vec<(usize, i8)> {
        let z0_n = U256::from_be_bytes(z0).reduce_mod_n();
        let z1_n = U256::from_be_bytes(z1).reduce_mod_n();
        let d = z0_n.sub_mod_n(z1_n).mul_mod_n(U256::from_u64(2));
        let target = d.neg_mod_n();
        let i = self.signed_table.partition_point(|row| row.0 < target);
        let len = self.signed_table.len();
        let mut out = Vec::new();
        for cand_idx in [i.wrapping_sub(1), i, 0, len.saturating_sub(1)] {
            if cand_idx < len {
                let (_, entry, e) = self.signed_table[cand_idx];
                if predicate_sign_of(z0, z1, self.scalars[entry], d_bytes)
                    .ok()
                    .flatten()
                    == Some(e)
                    && !out.contains(&(entry, e))
                {
                    out.push((entry, e));
                }
            }
        }
        out
    }

    fn assign_distinct_with_pins(&self, cand: &[Vec<(usize, i8)>]) -> Option<Vec<(usize, i8)>> {
        fn dfs(
            lock: &PqsbPinLock,
            cand: &[Vec<(usize, i8)>],
            pos: usize,
            chosen: &mut Vec<(usize, i8)>,
        ) -> bool {
            if pos == lock.limits.len() {
                let entries: Vec<usize> = chosen.iter().map(|x| x.0).collect();
                let Some((_, tags)) = picks_and_pins(lock.scalars.len(), lock.pins_k, &entries)
                else {
                    return false;
                };
                return count_arrangements(
                    lock.scalars.len(),
                    lock.limits.len(),
                    lock.pins_k,
                    &entries,
                    &tags,
                ) <= lock.cutoff;
            }
            for &(entry, sign) in &cand[pos] {
                if chosen.iter().all(|&(prev, _)| prev != entry) {
                    chosen.push((entry, sign));
                    if dfs(lock, cand, pos + 1, chosen) {
                        return true;
                    }
                    chosen.pop();
                }
            }
            false
        }

        let mut chosen = Vec::with_capacity(self.limits.len());
        if dfs(self, cand, 0, &mut chosen) {
            Some(chosen)
        } else {
            None
        }
    }

    pub fn try_tx(&self, tx: &BitcoinTx, amount_sat: i64) -> Option<Vec<(usize, i8)>> {
        let dig = self.digests(tx, amount_sat).ok()?;
        let mut order: Vec<usize> = (0..self.limits.len()).collect();
        order.sort_by_key(|&i| self.limits[i]);
        let mut cand: Vec<Vec<(usize, i8)>> = vec![Vec::new(); self.limits.len()];
        for i in order {
            let m = self.matches_position(dig[i + 1], dig[i], self.limits[i]);
            if m.is_empty() {
                return None;
            }
            cand[i] = m;
        }
        self.assign_distinct_with_pins(&cand)
    }

    pub fn build_witness(
        &self,
        tx: &BitcoinTx,
        amount_sat: i64,
        sol: &[(usize, i8)],
    ) -> Result<(Vec<Vec<u8>>, usize), String> {
        let dig = self.digests(tx, amount_sat)?;
        let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
        let (idxs, tag_idxs) = picks_and_pins(self.scalars.len(), self.pins_k, &entries)
            .ok_or("pins cannot be met")?;
        let arr = count_arrangements(
            self.scalars.len(),
            self.limits.len(),
            self.pins_k,
            &entries,
            &tag_idxs,
        );
        if arr > self.cutoff {
            return Err(format!("arrangements {arr} exceeds cutoff {}", self.cutoff));
        }

        let mut groups: Vec<Vec<Vec<u8>>> = Vec::with_capacity(sol.len());
        for (i, &(entry, e)) in sol.iter().enumerate() {
            let items = derive_witness_items(dig[i + 1], dig[i], self.scalars[entry], e)
                .ok_or("zero-key degeneracy hit on candidate")?;
            let mut g = Vec::new();
            if i < self.pins_k {
                g.push(self.tags[tag_idxs[i]].to_vec());
            }
            g.push(items.short_sig_t_der);
            g.push(items.pubkey_a_compressed);
            g.push(self.openings[entry].clone());
            g.push(items.pubkey_b_compressed);
            g.push(encode_script_num(idxs[i] as i64));
            groups.push(g);
        }

        let last_dig = *dig.last().unwrap();
        let (lr, ls) = ecdsa_sign_rfc6979(self.ordinary_sk, last_dig).ok_or("co-sig failed")?;
        let last_der = encode_der_sig(lr, ls, SIGHASH_ALL);

        let mut witness = Vec::new();
        witness.push(last_der);
        for g in groups.into_iter().rev() {
            witness.extend(g);
        }
        witness.push(self.witness_script.clone());
        Ok((witness, arr))
    }

    /// Parallel multi-threaded pure-Rust SHA-256 midstate search solver across `tx.locktime`.
    /// Enforces `F-04` uint32 locktime range overflow protection via checked arithmetic.
    pub fn solve_parallel(
        &self,
        template_tx: &BitcoinTx,
        amount_sat: i64,
        threads: usize,
        max_tries: u64,
    ) -> Option<(BitcoinTx, PqsbSolveResult)> {
        self.solve_range_with_base(
            template_tx,
            amount_sat,
            LOCKTIME_PQSB_BASE,
            1,
            threads,
            max_tries,
        )
        .ok()
        .flatten()
    }

    /// Validates a solver search job range (`F-04` uint32 locktime range overflow protection).
    pub fn validate_solver_job_range(g_start: u32, gate_count: u64) -> Result<(), String> {
        if gate_count == 0 {
            return Err("solver job gate_count must be > 0".into());
        }
        if (g_start as u64).saturating_add(gate_count) > 0x1_0000_0000 {
            return Err(format!(
                "solver locktime range [{g_start} + {gate_count}) overflows uint32 address space (F-04)"
            ));
        }
        Ok(())
    }

    /// Validates BIP-68 relative-locktime sequence index (`seq < 2^31`, remediating `F-03`).
    pub fn validate_bip68_sequence(seq: u32) -> Result<u32, String> {
        if seq >= (1 << 31) {
            return Err(format!(
                "sequence index {seq} >= 2^31 overflows BIP-68 value bits (F-03)"
            ));
        }
        Ok(SEQ_NO_RELATIVE_TIMELOCK | seq)
    }

    /// Multi-job sequence solver (`F-03` remediation): resumes remaining locktime offsets/sequence jobs
    /// rather than skipping an entire batch if a candidate arrangement fails `try_tx`/`build_witness`.
    pub fn solve_multi_sequence(
        &self,
        template_tx: &BitcoinTx,
        amount_sat: i64,
        start_seq: u32,
        max_jobs: u32,
        locktimes_per_job: u64,
        threads: usize,
    ) -> Result<Option<(BitcoinTx, PqsbSolveResult)>, String> {
        Self::validate_solver_job_range(LOCKTIME_PQSB_BASE, locktimes_per_job)?;
        for j_off in 0..max_jobs {
            let seq = start_seq
                .checked_add(j_off)
                .ok_or_else(|| "sequence counter u32 overflow".to_string())?;
            Self::validate_bip68_sequence(seq)?;
            if let Some(found) = self.solve_range_with_base(
                template_tx,
                amount_sat,
                LOCKTIME_PQSB_BASE,
                seq,
                threads,
                locktimes_per_job,
            )? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn solve_range_with_base(
        &self,
        template_tx: &BitcoinTx,
        amount_sat: i64,
        base_locktime: u32,
        seq_index: u32,
        threads: usize,
        max_tries: u64,
    ) -> Result<Option<(BitcoinTx, PqsbSolveResult)>, String> {
        Self::validate_solver_job_range(base_locktime, max_tries)?;
        let encoded_seq = Self::validate_bip68_sequence(seq_index)?;

        let mut strictest_pos = 0usize;
        for (i, &lim) in self.limits.iter().enumerate() {
            if lim < self.limits[strictest_pos] {
                strictest_pos = i;
            }
        }
        let d_strict = self.limits[strictest_pos];
        let mut work_tx = template_tx.clone();
        work_tx.inputs[0].sequence = encoded_seq;

        let pre_a = work_tx
            .bip143_preimage(
                0,
                &self.witness_script[self.codesep_offsets[strictest_pos]..],
                amount_sat,
                SIGHASH_ALL as u32,
            )
            .map_err(|e| e.to_string())?;
        let pre_b = work_tx
            .bip143_preimage(
                0,
                &self.witness_script[self.codesep_offsets[strictest_pos + 1]..],
                amount_sat,
                SIGHASH_ALL as u32,
            )
            .map_err(|e| e.to_string())?;

        // Align 64-byte midstates before last 8 bytes (locktime + hashtype)
        let cut_a = ((pre_a.len() - 8) / 64) * 64;
        let cut_b = ((pre_b.len() - 8) / 64) * 64;
        let mid_a = sha256_midstate_prefix(&pre_a[..cut_a]);
        let mid_b = sha256_midstate_prefix(&pre_b[..cut_b]);
        let tail_a_base = &pre_a[cut_a..pre_a.len() - 8];
        let tail_b_base = &pre_b[cut_b..pre_b.len() - 8];

        let found = AtomicBool::new(false);
        let tries_counter = AtomicU64::new(0);
        let worker_count = threads.max(1);
        let result_mutex = std::sync::Mutex::new(None);

        std::thread::scope(|s| {
            for tid in 0..worker_count {
                let f_ref = &found;
                let tc_ref = &tries_counter;
                let res_ref = &result_mutex;
                let wtx_ref = &work_tx;
                s.spawn(move || {
                    let mut lt_offset = tid as u64;
                    let mut buf_a = Vec::with_capacity(tail_a_base.len() + 8);
                    let mut buf_b = Vec::with_capacity(tail_b_base.len() + 8);
                    while lt_offset < max_tries && !f_ref.load(Ordering::Relaxed) {
                        let Some(lt) = u32::try_from(lt_offset)
                            .ok()
                            .and_then(|d| base_locktime.checked_add(d))
                        else {
                            break;
                        };
                        buf_a.clear();
                        buf_a.extend_from_slice(tail_a_base);
                        buf_a.extend_from_slice(&lt.to_le_bytes());
                        buf_a.extend_from_slice(&(SIGHASH_ALL as u32).to_le_bytes());

                        buf_b.clear();
                        buf_b.extend_from_slice(tail_b_base);
                        buf_b.extend_from_slice(&lt.to_le_bytes());
                        buf_b.extend_from_slice(&(SIGHASH_ALL as u32).to_le_bytes());

                        let z1 = sha256d_from_midstate(&mid_a, cut_a, &buf_a);
                        let z0 = sha256d_from_midstate(&mid_b, cut_b, &buf_b);
                        tc_ref.fetch_add(1, Ordering::Relaxed);

                        if !self.matches_position(z0, z1, d_strict).is_empty() {
                            let mut cand_tx = wtx_ref.clone();
                            cand_tx.locktime = lt;
                            // F-03 isolation: only accept verified & cutoff-compliant solution; otherwise keep scanning
                            if let Some(sol) = self.try_tx(&cand_tx, amount_sat)
                                && let Ok((wit, arr)) =
                                    self.build_witness(&cand_tx, amount_sat, &sol)
                            {
                                cand_tx.inputs[0].witness = wit;
                                let vsize = cand_tx.vsize();
                                let mut guard = res_ref.lock().unwrap();
                                if guard.is_none() {
                                    f_ref.store(true, Ordering::Relaxed);
                                    *guard = Some((
                                        cand_tx,
                                        PqsbSolveResult {
                                            locktime: lt,
                                            sequence: encoded_seq,
                                            tries_evaluated: tc_ref.load(Ordering::Relaxed),
                                            arrangements_exposed: arr,
                                            selected_entries: sol,
                                            vsize,
                                        },
                                    ));
                                }
                                return;
                            }
                        }
                        lt_offset += worker_count as u64;
                    }
                });
            }
        });

        Ok(result_mutex.into_inner().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqsb_transaction::{TxInput, TxOutput};

    #[test]
    fn solver_guards_reject_f03_sequence_and_f04_uint32_overflow() {
        // F-04 uint32 range overflow
        assert!(PqsbPinLock::validate_solver_job_range(u32::MAX - 10, 11).is_ok());
        assert!(PqsbPinLock::validate_solver_job_range(u32::MAX - 10, 12).is_err());
        assert!(PqsbPinLock::validate_solver_job_range(0, 0).is_err());

        // F-03 BIP-68 sequence bit overflow
        assert!(PqsbPinLock::validate_bip68_sequence(0).is_ok());
        assert!(PqsbPinLock::validate_bip68_sequence((1 << 31) - 1).is_ok());
        assert!(PqsbPinLock::validate_bip68_sequence(1 << 31).is_err());
    }

    #[test]
    fn multi_sequence_solver_continues_across_jobs_and_rejected_candidates() {
        let lock = PqsbPinLock::from_seed([0x77; 32], vec![59; 9], 79, 4).unwrap();
        let tmpl = BitcoinTx {
            version: 2,
            inputs: vec![TxInput {
                txid_le: [0x11; 32],
                vout: 0,
                script_sig: Vec::new(),
                sequence: SEQ_NO_RELATIVE_TIMELOCK,
                witness: Vec::new(),
            }],
            outputs: vec![TxOutput {
                value_sat: 90_000,
                script_pubkey: [&[0x00u8, 0x14][..], &[0x22; 20]].concat(),
            }],
            locktime: LOCKTIME_PQSB_BASE,
        };
        // Searching 200 tries/job across multiple jobs succeeds without dropping remaining jobs if early try misses
        let res = lock
            .solve_multi_sequence(&tmpl, 100_000, 1, 8, 50_000, 2)
            .expect("valid range must execute cleanly");
        assert!(res.is_some());
    }
}
