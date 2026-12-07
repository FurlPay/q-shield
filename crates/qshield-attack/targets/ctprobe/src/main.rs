//! Probe binary: signing loop, used only for binary/disassembly inspection.
//!
//! This is NOT the QShield test engine. It exists so the same source can be
//! rebuilt at several optimization levels and the resulting machine code
//! compared for secret-dependent branches.

fn main() {
    let (sk, pk) = falcon_rust::falcon512::keygen([12u8; 32]);
    let msg = b"qshield-ctprobe";
    let mut acc = 0usize;
    for _ in 0..50 {
        let sig = falcon_rust::falcon512::sign(msg, &sk);
        if falcon_rust::falcon512::verify(msg, &sig, &pk) {
            acc += 1;
        }
    }
    println!("verified {acc}/50");
}