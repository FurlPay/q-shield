// LibFuzzer target entrypoint: bitcoin_script (cargo-fuzz compatible)
#![no_main]

use qshield_qa::{audit_pqsb_profile, ResumeScanCursor};

pub fn fuzz_bitcoin_script_input(data: &[u8]) {
    if data.len() >= 10 {
        let h = (data[0] as u32) % 24;
        let w = u64::from_le_bytes([
            data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
        ]);
        let flags = data[9];
        let _ = audit_pqsb_profile(h, w, Some(978_653), (flags & 1) != 0, (flags & 2) != 0);
        let mut cursor = ResumeScanCursor::default();
        let _ = cursor.ingest_block(100, &["tx0", "tx1"]);
        let _ = cursor.ingest_block(100, &["tx2"]);
    }
}
