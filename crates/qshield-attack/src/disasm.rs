//! Disassembly analysis: branch counts are NOT constant-time evidence.
//!
//! A conditional jump on a public input (message length, algorithm selector)
//! is normal code. Only a branch whose condition derives from secret key
//! material is a constant-time concern. This module counts categories and
//! refuses to conflate them.

/// A classified instruction from a disassembly listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum InsnClass {
    ConditionalBranch,
    UnconditionalBranch,
    Call,
    Div,
    Fpu,
    Memory,
    Other,
}

/// Aggregate counts for one binary.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DisasmStats {
    pub opt_level: String,
    pub bytes: u64,
    pub lines: usize,
    pub conditional_branches: usize,
    pub unconditional_branches: usize,
    pub calls: usize,
    pub divides: usize,
    pub fpu_ops: usize,
    pub memory_ops: usize,
}

impl DisasmStats {
    /// Fraction of all branches that are conditional.
    pub fn conditional_fraction(&self) -> f64 {
        let total = self.conditional_branches + self.unconditional_branches;
        if total == 0 { 0.0 } else { self.conditional_branches as f64 / total as f64 }
    }

    /// Explicitly refuses to answer a security question.
    pub fn proves_constant_time(&self) -> bool {
        false
    }
}

fn is_hex_byte(tok: &str) -> bool {
    tok.len() == 2 && tok.chars().all(|c| c.is_ascii_hexdigit())
}

/// Split a dumpbin line into (mnemonic, operands). None if not an instruction.
/// Skips the hex byte column: reading the second whitespace token reads a
/// HEX BYTE, not a mnemonic, and classifies everything as 'other'.
pub fn split_insn(line: &str) -> Option<(&str, &str)> {
    let l = line.trim();
    let colon = l.find(':')?;
    let rest = &l[colon + 1..];
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let mut i = 0;
    while i < toks.len() && is_hex_byte(toks[i]) {
        i += 1;
    }
    if i >= toks.len() {
        return None;
    }
    Some((toks[i], toks.get(i + 1).copied().unwrap_or("")))
}

/// Classify one instruction.
pub fn classify(line: &str) -> Option<InsnClass> {
    let (mnemonic, _ops) = split_insn(line)?;
    let m = mnemonic.to_ascii_lowercase();
    let b = m.split('.').next().unwrap_or("");
    Some(match b {
        "je" | "jne" | "jz" | "jnz" | "jl" | "jle" | "jg" | "jge" | "jb" | "jbe" | "ja"
        | "jae" | "js" | "jns" | "jo" | "jno" | "jp" | "jnp" | "jcxz" | "jecxz" | "jrcxz"
        | "cbz" | "cbnz" | "tbz" | "tbnz" => InsnClass::ConditionalBranch,
        "jmp" | "b" | "br" | "ret" => InsnClass::UnconditionalBranch,
        "call" | "bl" | "blr" => InsnClass::Call,
        "div" | "idiv" => InsnClass::Div,
        "fdiv" | "fdivr" | "vdivsd" | "vdivss" | "movss" | "movsd" | "cvtsi2sd"
        | "cvtsd2si" => InsnClass::Fpu,
        _ if b.starts_with("mov") || b.starts_with("lea") || b.starts_with("push") => InsnClass::Memory,
        _ => InsnClass::Other,
    })
}
pub fn tally(opt_level: &str, bytes: u64, listing: &str) -> DisasmStats {
    let mut s = DisasmStats {
        opt_level: opt_level.to_string(),
        bytes,
        lines: listing.lines().count(),
        conditional_branches: 0,
        unconditional_branches: 0,
        calls: 0,
        divides: 0,
        fpu_ops: 0,
        memory_ops: 0,
    };
    for line in listing.lines() {
        match classify(line) {
            Some(InsnClass::ConditionalBranch) => s.conditional_branches += 1,
            Some(InsnClass::UnconditionalBranch) => s.unconditional_branches += 1,
            Some(InsnClass::Div) => s.divides += 1,
            Some(InsnClass::Fpu) => s.fpu_ops += 1,
            Some(InsnClass::Memory) => s.memory_ops += 1,
            Some(InsnClass::Call) => s.calls += 1,
            _ => {}
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

const JE: &str = "  000000014000107F: 74 12              je          0000000140001093";
const DIV: &str = "  0000000140014BA3: 48 F7 F3           div         rax,rbx";

#[test]
fn the_hex_byte_column_is_not_mistaken_for_a_mnemonic() {
    assert_eq!(split_insn(JE).map(|(m, _)| m), Some("je"));
    assert_eq!(classify(JE), Some(InsnClass::ConditionalBranch));
    assert_eq!(classify(DIV), Some(InsnClass::Div));
}

#[test]
fn unconditional_and_call_are_separate_from_conditional() {
    let jmp = "  00000001400010A0: E9 05              jmp         00000001400010A5";
    assert_eq!(classify(jmp), Some(InsnClass::UnconditionalBranch));
}

#[test]
fn branches_are_counted_without_claiming_security() {
    let listing = [JE, JE, DIV].join("\n");
    let s = tally("2", 1000, &listing);
    assert_eq!(s.conditional_branches, 2);
    assert_eq!(s.divides, 1);
    assert!(!s.proves_constant_time(), "branch counting never proves constant time");
}
}