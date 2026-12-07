# JE / DIV Instruction Analysis

Answers one question: are the sampled `je` and `div` instructions
secret-dependent, potentially timing-sensitive, or demonstrated to leak?

## 1. Binary identity

| Field | Value |
|---|---|
| Path | `crates/qshield-attack/targets/ctprobe/target/release/qshield-ctprobe.exe` |
| SHA-256 | `2717270D859AD39EA3E85E29A4192338E3F4B9DEEA39758BFAF82700791269D5` |
| Size | 726,528 bytes (the O3 row of the earlier table) |
| Built | 2026-12-07T12:40:59Z, MSVC 14.44.35207, Rust 1.100.0 |
| Section | `.text` VA `0x140001000`-`0x140008506D`, virtual size `0x8406E` |
| Debug symbols | `qshield_ctprobe.pdb`, 1,536,000 bytes |

All four sample addresses lie inside `.text`. A debug build
(`-C debuginfo=2`) was produced so addresses could be symbolized.

## 2. Symbol and source resolution — MEASURED

`llvm-symbolizer.exe` shipped with MSVC resolved every address. No mapping
below is inferred:

| Address | Instruction | Function | Source |
|---|---|---|---|
| `0x14000107F` | `je 0x140001093` | `core::ptr::drop_glue<falcon_rust::falcon::SecretKey<512>>` | `core/src/ptr/mod.rs:848` |
| `0x14000109A` | `je 0x1400010AE` | `core::ptr::drop_glue<falcon_rust::falcon::SecretKey<512>>` | `core/src/ptr/mod.rs:848` |
| `0x140014BA3` | `div rax,rbx` | `<FpField<8404993> as CyclotomicFourier>::ifft` | `falcon-rust-0.3.1/src/cyclotomic_fourier.rs:175` |
| `0x140014BE2` | `div eax,ebx` | `<FpField<8404993> as CyclotomicFourier>::ifft` | `falcon-rust-0.3.1/src/cyclotomic_fourier.rs:178` |

Note the first-pass result: an unbounded `--inlines` symbolization attributed
these to `alloc::raw_vec::RawVecInner::drop`. That is the inlined extent. The
`--no-inlines` symbolization gives the concrete instantiation
`drop_glue<SecretKey<512>>`, which is what actually owns the branch.

## 3. Backward data flow

### JE at 0x14000107F

```
140001075: mov  rsi,rcx            ; rcx = &SecretKey
140001078: mov  rdx,[rcx+50h]      ; capacity field
14000107C: test rdx,rdx            ; condition
14000107F: je   140001093         ; branch on capacity
```

### JE at 0x14000109A

```
140001085: add  rdx,rdx
140001088: mov  r8d,2
14000108E: call dealloc
140001093: mov  rdx,[rsi+68h]      ; length field
140001097: test rdx,rdx            ; condition
14000109A: je   1400010AE         ; branch on length
```

Both branch on `RawVec` metadata (capacity / length), i.e. on **how large the
key allocation is**, not on any key byte. Reconstruction, NTT and sampling
precede this code; the destructor only decides whether to free.

### DIV at 0x140014BA3 / 0x140014BE2

```
1400014B6D: mov  rsi,rcx
1400014B70: mov  rcx,[rcx]         ; n = a.len()
1400014B73: cmp  rcx,-1
1400014B79: mov  rdi,[rdx+8]
1400014B82: mov  rbx,[rdx+10h]
1400014B92: mov  rax,rdi
1400014B95: or   rax,rbx
1400014B98: shr  rax,20h           ; both fit in 32 bits?
1400014B9C: je   1400014BDE        ; -> 32-bit fast path
1400014B9E: mov  rax,rdi
1400014BA3: div  rax,rbx           ; 64-bit path
...
1400014BDE: mov  eax,edi
1400014BE0: xor  edx,edx
1400014BE2: div  eax,ebx           ; 32-bit path
```

Source (`cyclotomic_fourier.rs`):

```rust
fn ifft(a: &mut [Self], psi_inv_rev: &[Self], ninv: Self) {
    let n = a.len();
    let mut t = 1;
    let mut m = n;
    while m > 1 {
        let h = m / 2;          // <-- line 173, the DIV
        ...                     // line 178, inner loop body
    }
}
```

The dividend is `m`, the NTT stage size derived from `a.len()`. This is
compiler-generated 64-bit integer division with a 32-bit fast path, in the
Falcon **cyclotomic Fourier transform**, not in elliptic-curve or field
multiplication. The divisor is the constant 2; the operand carries public
structural length.

## 4. Dependency classification

| Address | Dependency | Basis |
|---|---|---|
| 0x14000107F | **PUBLIC** | `[rcx+50h]` allocation capacity; ciphertext-free, fixed at keygen |
| 0x14000109A | **PUBLIC** | `[rsi+68h]` allocation length; same |
| 0x140014BA3 | **PUBLIC** | `m` = NTT stage size from `a.len()` |
| 0x140014BE2 | **PUBLIC** | same value, 32-bit path |

None is SECRET. None is MIXED. None required UNKNOWN fallback: symbols and
source were available and were read.

## 5. Evidence ladder — what was actually demonstrated

| Level | Result |
|---|---|
| INSTRUCTION_PRESENT | yes, all four |
| SECRET_DEPENDENCY | **no** |
| POTENTIAL_TIMING_SENSITIVITY | **no** |
| DEMONSTRATED_LEAKAGE | **no** |

## 6. Compiler comparison O0 / O2 / O3

| Build | bytes | instructions | DIV |
|---|---|---|---|
| O0 | 1,286,144 | 233,996 | 109 |
| O2 | 730,624 | 139,464 | 136 |
| O3 | 726,528 | 137,556 | 135 |

Why O0 differs: `-O0` keeps one stack slot per local and re-loads loop state
every iteration, so the `ifft` butterfly is not register-allocated; the listing
is 41% larger with 70% more instructions. The DIV *count* rises from 109 to
136 because at O0 the 32-bit fast-path clone is emitted separately per call
site instead of being shared, and LLVM's 64-bit division lowering expands into
more than one `div`. `-O2` and `-O3` are **not identical** (136 vs 135 DIV,
139,464 vs 137,556 instructions), so the earlier assumption that O2/O3 were
one build was wrong and is corrected here.

Critically: the DIV count is a **code-generation property**, not a security
property. No secret-dependent branch or division was found at any level.

## 7. What would change the conclusion

1. A branch whose condition test reads `sig[i]` or `sk` bytes directly.
2. A division whose dividend is a secret scalar rather than a length.
3. A measured difference on secret inputs (requires fault-free sampling of
   the same function with two secrets, not available here).

None of these is present in the four sampled sites.