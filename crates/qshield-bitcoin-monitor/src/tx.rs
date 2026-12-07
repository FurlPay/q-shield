#![forbid(unsafe_code)]

//! Layer 3 foundation: bounds-checked Bitcoin transaction deserializer plus
//! explicitly separated structural and value-conservation checks.
//!
//! Three stages, deliberately distinct:
//!
//! - **A. Deserialization** (`parse_transaction`): can the bytes be read as a
//!   transaction at all?
//! - **B. Structural checks** (`check_structure`): duplicate inputs, emptiness,
//!   coinbase shape. Uses transaction bytes only.
//! - **C. Contextual value checks** (`check_value_conservation`): needs prevout
//!   amounts supplied by the caller. Never invents input values.
//!
//! Successful deserialization is **not** a consensus verdict. Stage C without
//! prevouts cannot decide value conservation, by design.

/// 21,000,000 BTC in satoshis.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// Hard cap on inputs/outputs; blocks allocation attacks via length prefixes.
pub const MAX_ITEMS: u64 = 1_000_000;

/// Hard cap on witness stack items per input.
pub const MAX_WITNESS_ITEMS: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    Truncated(&'static str),
    NonCanonicalCompactSize,
    ValueOutOfRange(u64),
    TotalValueOutOfRange,
    TooManyItems,
    Empty,
    /// Bytes remained after locktime: the input is not exactly one transaction.
    TrailingBytes(usize),
    /// SegWit marker present with a flag other than 0x01.
    InvalidWitnessFlag(u8),
    /// Prevout amounts supplied do not match the input count.
    PrevoutCountMismatch {
        inputs: usize,
        prevouts: usize,
    },
    /// Outputs exceed inputs; the difference would be negative.
    InputsExceedingOutputs,
    /// The same outpoint appears twice.
    DuplicateInput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    pub prev_txid: [u8; 32],
    pub prev_index: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    pub version: i32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    /// One witness stack per input; empty for legacy transactions.
    pub witnesses: Vec<Vec<Vec<u8>>>,
    pub lock_time: u32,
}

impl Tx {
    pub const fn is_segwit(&self) -> bool {
        !self.witnesses.is_empty()
    }

    /// Coinbase shape: exactly one input with a null outpoint.
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1
            && self.inputs[0].prev_txid == [0u8; 32]
            && self.inputs[0].prev_index == 0xffff_ffff
    }

    pub fn total_output_value(&self) -> Result<u64, TxError> {
        let mut total: u64 = 0;
        for out in &self.outputs {
            if out.value_sats > MAX_MONEY {
                return Err(TxError::ValueOutOfRange(out.value_sats));
            }
            total = total
                .checked_add(out.value_sats)
                .ok_or(TxError::TotalValueOutOfRange)?;
            if total > MAX_MONEY {
                return Err(TxError::TotalValueOutOfRange);
            }
        }
        Ok(total)
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn take(&mut self, n: usize, field: &'static str) -> Result<&'a [u8], TxError> {
        let end = self.pos.checked_add(n).ok_or(TxError::Truncated(field))?;
        if end > self.data.len() {
            return Err(TxError::Truncated(field));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self, field: &'static str) -> Result<u8, TxError> {
        Ok(self.take(1, field)?[0])
    }

    fn u32(&mut self, field: &'static str) -> Result<u32, TxError> {
        let b = self.take(4, field)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self, field: &'static str) -> Result<u64, TxError> {
        let b = self.take(8, field)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Canonical-only CompactSize; non-minimal encodings are rejected.
    fn compact_size(&mut self, field: &'static str) -> Result<u64, TxError> {
        let first = self.u8(field)?;
        match first {
            0xfd => {
                let b = self.take(2, field)?;
                let v = u16::from_le_bytes([b[0], b[1]]) as u64;
                if v < 0xfd {
                    return Err(TxError::NonCanonicalCompactSize);
                }
                Ok(v)
            }
            0xfe => {
                let v = self.u32(field)? as u64;
                if v < 0x1_0000 {
                    return Err(TxError::NonCanonicalCompactSize);
                }
                Ok(v)
            }
            0xff => {
                let v = self.u64(field)?;
                if v < 0x1_0000_0000 {
                    return Err(TxError::NonCanonicalCompactSize);
                }
                Ok(v)
            }
            n => Ok(n as u64),
        }
    }

    fn var_bytes(&mut self, field: &'static str) -> Result<Vec<u8>, TxError> {
        let len = self.compact_size(field)?;
        let len = usize::try_from(len).map_err(|_| TxError::Truncated(field))?;
        Ok(self.take(len, field)?.to_vec())
    }
}

/// Stage A: deserialize a legacy or SegWit transaction. Rejects trailing bytes.
pub fn parse_transaction(data: &[u8]) -> Result<Tx, TxError> {
    let mut c = Cursor::new(data);
    let version = c.u32("version")? as i32;

    // SegWit marker: 0x00 in the input-count position, followed by flag 0x01.
    let segwit = c.peek() == Some(0x00);
    if segwit {
        let _marker = c.u8("segwit marker")?;
        let flag = c.u8("segwit flag")?;
        if flag != 0x01 {
            return Err(TxError::InvalidWitnessFlag(flag));
        }
    }

    let in_count = c.compact_size("input count")?;
    if in_count > MAX_ITEMS {
        return Err(TxError::TooManyItems);
    }
    let mut inputs = Vec::new();
    for _ in 0..in_count {
        let mut prev_txid = [0u8; 32];
        prev_txid.copy_from_slice(c.take(32, "prev txid")?);
        let prev_index = c.u32("prev index")?;
        let script_sig = c.var_bytes("scriptSig")?;
        let sequence = c.u32("sequence")?;
        inputs.push(TxIn {
            prev_txid,
            prev_index,
            script_sig,
            sequence,
        });
    }

    let out_count = c.compact_size("output count")?;
    if out_count > MAX_ITEMS {
        return Err(TxError::TooManyItems);
    }
    let mut outputs = Vec::new();
    for _ in 0..out_count {
        let value_sats = c.u64("value")?;
        if value_sats > MAX_MONEY {
            return Err(TxError::ValueOutOfRange(value_sats));
        }
        let script_pubkey = c.var_bytes("scriptPubKey")?;
        outputs.push(TxOut {
            value_sats,
            script_pubkey,
        });
    }

    let mut witnesses: Vec<Vec<Vec<u8>>> = Vec::new();
    if segwit {
        witnesses.reserve(inputs.len());
        for _ in 0..inputs.len() {
            let items = c.compact_size("witness item count")?;
            if items > MAX_WITNESS_ITEMS {
                return Err(TxError::TooManyItems);
            }
            let mut stack = Vec::new();
            for _ in 0..items {
                stack.push(c.var_bytes("witness item")?);
            }
            if stack.is_empty() {
                return Err(TxError::Empty);
            }
            witnesses.push(stack);
        }
    }

    let lock_time = c.u32("locktime")?;

    if c.remaining() != 0 {
        return Err(TxError::TrailingBytes(c.remaining()));
    }
    if inputs.is_empty() || outputs.is_empty() {
        return Err(TxError::Empty);
    }

    let tx = Tx {
        version,
        inputs,
        outputs,
        witnesses,
        lock_time,
    };
    tx.total_output_value()?;
    Ok(tx)
}

/// Stage B: structural checks decidable from transaction bytes alone.
pub fn check_structure(tx: &Tx) -> Result<(), TxError> {
    if tx.inputs.is_empty() || tx.outputs.is_empty() {
        return Err(TxError::Empty);
    }
    let mut seen: Vec<([u8; 32], u32)> = Vec::with_capacity(tx.inputs.len());
    for input in &tx.inputs {
        let key = (input.prev_txid, input.prev_index);
        if seen.contains(&key) {
            return Err(TxError::DuplicateInput);
        }
        seen.push(key);
    }
    tx.total_output_value()?;
    Ok(())
}

/// Stage C: value conservation. Requires one prevout amount per input.
///
/// Coinbase transactions have no real prevouts and must not be passed here.
pub fn check_value_conservation(tx: &Tx, prevout_sats: &[u64]) -> Result<u64, TxError> {
    if prevout_sats.len() != tx.inputs.len() {
        return Err(TxError::PrevoutCountMismatch {
            inputs: tx.inputs.len(),
            prevouts: prevout_sats.len(),
        });
    }
    let mut total_in: u64 = 0;
    for amount in prevout_sats {
        if *amount > MAX_MONEY {
            return Err(TxError::ValueOutOfRange(*amount));
        }
        total_in = total_in
            .checked_add(*amount)
            .ok_or(TxError::TotalValueOutOfRange)?;
        if total_in > MAX_MONEY {
            return Err(TxError::TotalValueOutOfRange);
        }
    }
    let total_out = tx.total_output_value()?;
    if total_out > total_in {
        return Err(TxError::InputsExceedingOutputs);
    }
    Ok(total_in - total_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(version: i32) -> Vec<u8> {
        version.to_le_bytes().to_vec()
    }

    fn one_in_one_out(value: u64) -> Vec<u8> {
        let mut v = header(1);
        v.push(0x01);
        v.extend_from_slice(&[0u8; 32]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x00);
        v.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        v.push(0x01);
        v.extend_from_slice(&value.to_le_bytes());
        v.push(0x02);
        v.extend_from_slice(&[0x51, 0x20]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v
    }

    #[test]
    fn parses_legacy_transaction() {
        let tx = parse_transaction(&one_in_one_out(50_000)).expect("legacy");
        assert!(!tx.is_segwit());
        assert_eq!(tx.total_output_value().unwrap(), 50_000);
        assert!(!tx.is_coinbase());
    }

    #[test]
    fn parses_segwit_transaction() {
        let mut v = header(2);
        v.extend_from_slice(&[0x00, 0x01]); // marker + flag
        v.push(0x01); // 1 input
        v.extend_from_slice(&[0x11u8; 32]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x00); // empty scriptSig
        v.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        v.push(0x01); // 1 output
        v.extend_from_slice(&1_000u64.to_le_bytes());
        v.push(0x02);
        v.extend_from_slice(&[0x00, 0x14]);
        v.push(0x02); // 2 witness items
        v.push(0x02);
        v.extend_from_slice(&[0xaa, 0xbb]);
        v.push(0x01);
        v.extend_from_slice(&[0xcc]);
        v.extend_from_slice(&0u32.to_le_bytes());

        let tx = parse_transaction(&v).expect("segwit");
        assert!(tx.is_segwit());
        assert_eq!(tx.witnesses.len(), 1);
        assert_eq!(tx.witnesses[0].len(), 2);
        assert_eq!(tx.witnesses[0][0], vec![0xaa, 0xbb]);
        assert_eq!(tx.witnesses[0][1], vec![0xcc]);
    }

    #[test]
    fn rejects_invalid_segwit_flag() {
        let mut v = header(2);
        v.extend_from_slice(&[0x00, 0x02]);
        assert_eq!(parse_transaction(&v), Err(TxError::InvalidWitnessFlag(2)));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut v = one_in_one_out(1);
        v.push(0x00);
        assert!(matches!(
            parse_transaction(&v),
            Err(TxError::TrailingBytes(1))
        ));
    }

    #[test]
    fn rejects_truncated_witness() {
        let mut v = header(2);
        v.extend_from_slice(&[0x00, 0x01]);
        v.push(0x01);
        v.extend_from_slice(&[0x11u8; 32]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x00);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x01);
        v.extend_from_slice(&1u64.to_le_bytes());
        v.push(0x00);
        v.push(0x02); // claims 2 witness items, supplies none
        assert!(matches!(parse_transaction(&v), Err(TxError::Truncated(_))));
    }

    #[test]
    fn rejects_non_canonical_compact_size() {
        let mut v = header(1);
        v.extend_from_slice(&[0xfd, 0x01, 0x00]);
        assert_eq!(parse_transaction(&v), Err(TxError::NonCanonicalCompactSize));
    }

    #[test]
    fn rejects_value_above_max_money() {
        let tx = parse_transaction(&one_in_one_out(MAX_MONEY + 1));
        assert!(matches!(tx, Err(TxError::ValueOutOfRange(_))));
    }

    // A zero input count is not representable in legacy serialization: 0x00 in
    // the input-count position IS the SegWit marker, so the next byte is read as
    // the witness flag. Bitcoin Core resolves this ambiguity the same way.
    #[test]
    fn zero_input_count_is_read_as_segwit_marker() {
        let mut v = header(1);
        v.push(0x00);
        v.push(0x00);
        v.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_transaction(&v), Err(TxError::InvalidWitnessFlag(0)));
    }

    #[test]
    fn rejects_zero_outputs() {
        let mut v = header(1);
        v.push(0x01);
        v.extend_from_slice(&[0u8; 32]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x00);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x00); // zero outputs
        v.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_transaction(&v), Err(TxError::Empty));
    }

    #[test]
    fn detects_duplicate_inputs() {
        let mut v = header(1);
        v.push(0x02);
        for _ in 0..2 {
            v.extend_from_slice(&[0u8; 32]);
            v.extend_from_slice(&7u32.to_le_bytes());
            v.push(0x00);
            v.extend_from_slice(&0u32.to_le_bytes());
        }
        v.push(0x01);
        v.extend_from_slice(&10u64.to_le_bytes());
        v.push(0x00);
        v.extend_from_slice(&0u32.to_le_bytes());
        let tx = parse_transaction(&v).expect("parses");
        assert_eq!(check_structure(&tx), Err(TxError::DuplicateInput));
    }

    #[test]
    fn conservation_accepts_and_computes_fee() {
        let tx = parse_transaction(&one_in_one_out(90_000)).expect("tx");
        let fee = check_value_conservation(&tx, &[100_000]).expect("conserved");
        assert_eq!(fee, 10_000);
    }

    #[test]
    fn conservation_rejects_unauthorized_value() {
        let tx = parse_transaction(&one_in_one_out(100_000)).expect("tx");
        assert_eq!(
            check_value_conservation(&tx, &[99_999]),
            Err(TxError::InputsExceedingOutputs)
        );
    }

    #[test]
    fn conservation_requires_matching_prevouts() {
        let tx = parse_transaction(&one_in_one_out(1)).expect("tx");
        assert_eq!(
            check_value_conservation(&tx, &[]),
            Err(TxError::PrevoutCountMismatch {
                inputs: 1,
                prevouts: 0
            })
        );
    }

    #[test]
    fn identifies_coinbase_shape() {
        let mut v = header(1);
        v.push(0x01);
        v.extend_from_slice(&[0u8; 32]);
        v.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        v.push(0x00);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x01);
        v.extend_from_slice(&5_000_000_000u64.to_le_bytes());
        v.push(0x00);
        v.extend_from_slice(&0u32.to_le_bytes());
        let tx = parse_transaction(&v).expect("coinbase");
        assert!(tx.is_coinbase());
    }
}

// ---- Q-SHIELD fuzz targets: tx deserialization, structure, conservation ----
#[cfg(test)]
mod qshield_fuzz_tx {
    use super::*;

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    const ITERATIONS: u32 = 20_000;

    fn legacy_seed() -> Vec<u8> {
        let mut v = 1i32.to_le_bytes().to_vec();
        v.push(0x01);
        v.extend_from_slice(&[0u8; 32]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x00);
        v.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        v.push(0x01);
        v.extend_from_slice(&50_000u64.to_le_bytes());
        v.push(0x02);
        v.extend_from_slice(&[0x51, 0x20]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v
    }

    fn segwit_seed() -> Vec<u8> {
        let mut v = 2i32.to_le_bytes().to_vec();
        v.extend_from_slice(&[0x00, 0x01]);
        v.push(0x01);
        v.extend_from_slice(&[0x11u8; 32]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0x00);
        v.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        v.push(0x01);
        v.extend_from_slice(&1_000u64.to_le_bytes());
        v.push(0x02);
        v.extend_from_slice(&[0x00, 0x14]);
        v.push(0x01);
        v.push(0x01);
        v.extend_from_slice(&[0xcc]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v
    }

    #[test]
    fn tx_pipeline_survives_adversarial_inputs() {
        let mut rng = XorShift(0xDEAD_BEEF_1234_5678);
        let mut executed = 0u32;
        let mut accepted = 0u32;
        let mut segwit_accepted = 0u32;
        let mut structure_ok = 0u32;
        let mut conserved = 0u32;

        for _ in 0..ITERATIONS {
            let mut buf = match rng.next() % 3 {
                0 => {
                    let len = (rng.next() % 220) as usize;
                    let mut b = Vec::with_capacity(len);
                    for _ in 0..len {
                        b.push((rng.next() & 0xff) as u8);
                    }
                    b
                }
                1 => legacy_seed(),
                _ => segwit_seed(),
            };

            if rng.next().is_multiple_of(2) && !buf.is_empty() {
                let ops = 1 + (rng.next() % 4) as usize;
                for _ in 0..ops {
                    if buf.is_empty() {
                        break;
                    }
                    let idx = (rng.next() as usize) % buf.len();
                    match rng.next() % 3 {
                        0 => buf[idx] ^= 1 << (rng.next() % 8),
                        1 => {
                            buf.remove(idx);
                        }
                        _ => buf.truncate(idx),
                    }
                }
            }

            let first = parse_transaction(&buf);
            let second = parse_transaction(&buf);
            assert_eq!(first, second, "deserialization must be deterministic");

            if let Ok(tx) = first {
                accepted += 1;
                if tx.is_segwit() {
                    segwit_accepted += 1;
                    assert_eq!(tx.witnesses.len(), tx.inputs.len());
                }
                // Stage B must never panic; it may legitimately reject.
                if check_structure(&tx).is_ok() {
                    structure_ok += 1;
                }
                // Stage C with prevouts equal to the output sum => zero fee.
                let outs = tx.total_output_value().expect("bounded");
                let prevouts = vec![outs / tx.inputs.len().max(1) as u64 + 1; tx.inputs.len()];
                if check_value_conservation(&tx, &prevouts).is_ok() {
                    conserved += 1;
                }
                assert!(tx.total_output_value().unwrap() <= MAX_MONEY);
            }
            executed += 1;
        }

        println!(
            "fuzz_tx: iterations={} accepted={} segwit={} structure_ok={} conserved={}",
            executed, accepted, segwit_accepted, structure_ok, conserved
        );
        assert_eq!(executed, ITERATIONS);
    }
}
