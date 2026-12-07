//! Present-day vulnerability patterns, complementary to the quantum/`crypto`
//! inventory in [`crate::rules`].
//!
//! These rules are *lexical*: a match is a lead for a human or an independent
//! engine, never proof. Every rule therefore reports `NOT_APPLICABLE` quantum
//! risk and starts a finding at `discovered` / `NOT_DEMONSTRATED` through the
//! normal pipeline.
//!
//! Several rules encode root causes observed in real incidents rather than
//! textbook bug classes, for example `std::regex_replace` used for literal
//! replacement in a shell-invoked notify command (Bitcoin Core `-walletnotify`,
//! fixed in 32.1) and cache keys built by concatenating variable-length fields
//! without length prefixes (Elements rangeproof cache, 2026).

use crate::rules::CryptoRule;
use qsec_core::{QuantumRisk, Severity};

pub const PATTERNSET_VERSION: &str = "qshield-vuln-patterns/2026.12.1";

const SECRET_REMEDIATION: &str = "Remove the literal from source, rotate the credential, and load it from a secret manager or environment at runtime. Assume the current value is compromised once committed.";
const INJECTION_REMEDIATION: &str = "Use a parameterised API or a non-shell execution path. Never build a command, SQL statement or markup string by concatenating untrusted input.";
const MEMORY_REMEDIATION: &str = "Replace with a bounded alternative (snprintf, strlcpy/strscpy, std::span, std::string_view) and prove the target buffer size at the call site.";
const TLS_REMEDIATION: &str = "Restore full certificate and hostname verification. A disabled verifier is equivalent to no transport authentication.";
const DESERIALIZE_REMEDIATION: &str = "Deserialize only into fixed, typed structures. Treat native or dynamic serialisation of untrusted bytes as remote code execution.";
const WEAK_CRYPTO_REMEDIATION: &str = "Replace with a modern primitive: AES-256-GCM or ChaCha20-Poly1305 for encryption, SHA-256/SHA-3 for hashing, Argon2id/scrypt for passwords, and an OS CSPRNG for randomness.";
const AUTH_REMEDIATION: &str = "Enforce a fixed, non-negotiable algorithm allowlist and reject tokens whose header or claims fail verification. Never trust the algorithm the token itself requests.";
const CONSENSUS_REMEDIATION: &str = "Treat consensus and cache code as the highest-trust boundary: require independent review, adversarial encoding tests and a fuzz target before merging.";
const CHAIN_REMEDIATION: &str = "Bind every key, nonce and blinding factor to a deterministic, persisted state machine and test rollback, restart and concurrent-session cases.";
const CONFIG_REMEDIATION: &str = "Default to the restrictive setting. Bind to loopback, keep debug and permissive CORS out of production configuration.";
const SUPPLY_REMEDIATION: &str = "Pin the dependency by version and hash from the registry lockfile. A git, branch or path dependency bypasses review and reproducibility.";

#[allow(clippy::too_many_arguments)]
const fn rule(
    id: &'static str,
    title: &'static str,
    family: &'static str,
    severity: Severity,
    needles: &'static [&'static str],
    tags: &'static [&'static str],
    remediation: &'static str,
    description: &'static str,
    impact: &'static str,
) -> CryptoRule {
    CryptoRule {
        id,
        title,
        category: "present-day",
        family,
        algorithm: family,
        severity,
        quantum_risk: QuantumRisk::NotApplicable,
        description,
        impact,
        remediation,
        needles,
        tags,
        max_hits_per_file: 2,
        excludes: &[],
    }
}

macro_rules! pat {
    ($id:literal, $title:literal, $family:literal, $sev:ident, $needles:expr, $tags:expr, $rem:expr, $desc:literal, $imp:literal) => {
        rule(
            $id,
            $title,
            $family,
            Severity::$sev,
            $needles,
            $tags,
            $rem,
            $desc,
            $imp,
        )
    };
}

/// Broad vulnerability patterns. IDs are `QS-VULN-nnn` and are stable.
pub const PATTERNS: &[CryptoRule] = &[
    // ---------------------------------------------------------------- secrets
    pat!(
        "QS-VULN-001",
        "Hardcoded AWS access key id",
        "secret",
        Critical,
        &["akia", "asia"],
        &["secret", "aws", "cwe-798"],
        SECRET_REMEDIATION,
        "An AWS-style access key identifier literal appears in source.",
        "A committed key id plus any reachable secret grants cloud access to whoever reads the repository or build artifact."
    ),
    pat!(
        "QS-VULN-002",
        "Hardcoded AWS secret access key",
        "secret",
        Critical,
        &["aws_secret_access_key", "aws_secret_key"],
        &["secret", "aws", "cwe-798"],
        SECRET_REMEDIATION,
        "An AWS secret access key field is assigned in source or configuration.",
        "Full AWS account takeover for the scope attached to the key."
    ),
    pat!(
        "QS-VULN-003",
        "Hardcoded GitHub token",
        "secret",
        Critical,
        &["ghp_", "gho_", "ghs_", "ghu_", "github_pat_"],
        &["secret", "scm", "cwe-798"],
        SECRET_REMEDIATION,
        "A GitHub personal-access or app token prefix appears in source.",
        "Repository read/write access, including supply-chain write access to CI workflows."
    ),
    pat!(
        "QS-VULN-004",
        "Hardcoded Slack token",
        "secret",
        Critical,
        &["xoxb-", "xoxp-", "xoxa-", "xoxs-"],
        &["secret", "chatops", "cwe-798"],
        SECRET_REMEDIATION,
        "A Slack API token prefix appears in source.",
        "Message exfiltration and lateral movement into operational channels."
    ),
    pat!(
        "QS-VULN-005",
        "Hardcoded Stripe live key",
        "secret",
        Critical,
        &["sk_live_", "rk_live_"],
        &["secret", "payments", "cwe-798"],
        SECRET_REMEDIATION,
        "A live payments API key appears in source.",
        "Direct financial loss through charges, refunds or payout redirection."
    ),
    pat!(
        "QS-VULN-006",
        "Embedded private key block",
        "secret",
        Critical,
        &[
            "begin rsa private key",
            "begin private key",
            "begin openssh private key",
            "begin ec private key",
            "begin dsa private key"
        ],
        &["secret", "key-material", "cwe-321"],
        SECRET_REMEDIATION,
        "A PEM/DER private key block is embedded in a scanned file.",
        "Impersonation, decryption and signing with the leaked identity."
    ),
    pat!(
        "QS-VULN-007",
        "Embedded mnemonic or seed phrase",
        "secret",
        Critical,
        &[
            "mnemonic =",
            "seed_phrase",
            "seedphrase",
            "recovery_phrase",
            "bip39_seed"
        ],
        &["secret", "wallet", "cwe-321"],
        CHAIN_REMEDIATION,
        "A wallet mnemonic or seed phrase field is assigned in source.",
        "Complete and irreversible loss of every wallet derived from the seed."
    ),
    pat!(
        "QS-VULN-008",
        "Hardcoded password constant",
        "secret",
        High,
        &["password = \"", "password: \"", "passwd = \"", "pwd = \""],
        &["secret", "credential", "cwe-798"],
        SECRET_REMEDIATION,
        "A password-like field is assigned a string literal.",
        "Credential reuse and privilege gain wherever that account exists."
    ),
    pat!(
        "QS-VULN-009",
        "Hardcoded bearer token",
        "secret",
        High,
        &["bearer eyj", "authorization: bearer "],
        &["secret", "token", "cwe-798"],
        SECRET_REMEDIATION,
        "A ready-to-use bearer token literal appears in source.",
        "Immediate impersonation of the token subject until rotation."
    ),
    pat!(
        "QS-VULN-010",
        "Hardcoded JWT literal",
        "secret",
        Medium,
        &["eyjhbgcioijiuzi1niisinr5cci6ikpxvcj9"],
        &["secret", "jwt", "cwe-798"],
        SECRET_REMEDIATION,
        "A base64 JWT payload header for an HS256 token appears in source.",
        "Token replay and, if the HMAC key is also present, forgery."
    ),
    // -------------------------------------------------------------- injection
    pat!(
        "QS-VULN-011",
        "Dynamic code evaluation",
        "injection",
        High,
        &["eval(", "new function(", "settimeout(\""],
        &["injection", "rce", "cwe-95"],
        INJECTION_REMEDIATION,
        "A string is evaluated as code at runtime.",
        "Arbitrary code execution in the process context when any part of the string is attacker-influenced."
    ),
    pat!(
        "QS-VULN-012",
        "Shell command construction",
        "injection",
        High,
        &[
            "os.system(",
            "popen(",
            "subprocess.call(",
            "check_output(",
            "shell=true"
        ],
        &["injection", "rce", "cwe-78"],
        INJECTION_REMEDIATION,
        "A shell command is executed, commonly by string construction.",
        "Command injection in the host account's privilege context."
    ),
    pat!(
        "QS-VULN-013",
        "Regex used for literal string replacement",
        "injection",
        High,
        &["regex_replace", "std::regex("],
        &["injection", "rce", "cwe-78", "incident-root-cause"],
        INJECTION_REMEDIATION,
        "A regular-expression replacement is used where a literal substring replacement was intended. This is the root-cause class of the Bitcoin Core `-walletnotify` command injection: regex metacharacters in a wallet name reached a shell-invoked command string.",
        "Command execution as the node operator when the replaced value reaches a shell or an interpreter."
    ),
    pat!(
        "QS-VULN-014",
        "Unparameterised SQL assembly",
        "injection",
        High,
        &[
            "select * from \" +",
            "select * from ' +",
            "where id = \" +",
            "where owner = '\" +",
            " + req.query.",
            " + req.params.",
            "format!(\"select",
            "f\"select * from",
            "query = \"select"
        ],
        &["injection", "sql", "cwe-89"],
        INJECTION_REMEDIATION,
        "A SQL statement is assembled from concatenated or interpolated input.",
        "Data disclosure, authentication bypass or destructive writes through SQL injection."
    ),
    pat!(
        "QS-VULN-015",
        "Unsafe HTML injection sink",
        "injection",
        High,
        &[
            "dangerouslysetinnerhtml",
            "innerhtml =",
            "document.write(",
            "v-html"
        ],
        &["injection", "xss", "cwe-79"],
        INJECTION_REMEDIATION,
        "Untrusted data can reach an HTML sink that bypasses escaping.",
        "Stored or reflected cross-site scripting, session theft and CSRF bypass."
    ),
    pat!(
        "QS-VULN-016",
        "Template rendering of untrusted input",
        "injection",
        Medium,
        &[
            "render_template_string",
            "jinja2.template(",
            "new handlebars("
        ],
        &["injection", "ssti", "cwe-1336"],
        INJECTION_REMEDIATION,
        "A template is compiled from a dynamic string.",
        "Server-side template injection leading to code execution in most engines."
    ),
    pat!(
        "QS-VULN-017",
        "Path construction from input",
        "injection",
        Medium,
        &[
            "path.join(user",
            "resolve(__dirname, input",
            "readfile(\"../",
            "readfilesync(\"../",
            "open(\"../",
            "include(\"../"
        ],
        &["injection", "path-traversal", "cwe-22"],
        INJECTION_REMEDIATION,
        "A filesystem path is built from relative segments or directly from user-controlled data.",
        "Arbitrary file read or overwrite outside the intended root."
    ),
    pat!(
        "QS-VULN-018",
        "Server-side request to input value",
        "injection",
        Medium,
        &[
            "requests.get(url",
            "fetch(req.",
            "http.get(user",
            "axios.get(url"
        ],
        &["ssrf", "cwe-918"],
        INJECTION_REMEDIATION,
        "An outbound request target is taken from a request or user value without an allowlist.",
        "Internal metadata, admin and loopback endpoints reachable from the server's network position."
    ),
    // --------------------------------------------------------------- memory C
    pat!(
        "QS-VULN-019",
        "Unbounded string copy",
        "memory",
        High,
        &["strcpy(", "strcat(", "stpcpy(", "wcscpy("],
        &["memory", "overflow", "cwe-120"],
        MEMORY_REMEDIATION,
        "A C string copy without a destination bound.",
        "Heap or stack buffer overflow when the source exceeds the destination."
    ),
    pat!(
        "QS-VULN-020",
        "Unbounded formatted write",
        "memory",
        High,
        &["sprintf(", "vsprintf("],
        &["memory", "overflow", "cwe-120"],
        MEMORY_REMEDIATION,
        "A formatted write with no destination size argument.",
        "Stack buffer overflow with attacker-influenced format arguments."
    ),
    pat!(
        "QS-VULN-021",
        "Inherently unsafe input read",
        "memory",
        Critical,
        &["gets(", "scanf(\"%s\"", "fscanf(\"%s\""],
        &["memory", "overflow", "cwe-242"],
        MEMORY_REMEDIATION,
        "An input function with no destination bound is used.",
        "Trivially exploitable stack overflow from any input source."
    ),
    pat!(
        "QS-VULN-022",
        "Unchecked memory copy length",
        "memory",
        Medium,
        &["memcpy(", "memmove("],
        &["memory", "overflow", "cwe-787"],
        MEMORY_REMEDIATION,
        "A raw memory copy is used; the length argument must be proven bounded at this call site.",
        "Heap overflow, underflow or overlapping-copy corruption when the length is not validated."
    ),
    pat!(
        "QS-VULN-023",
        "Stack allocation of dynamic size",
        "memory",
        Medium,
        &["alloca(", "char buf[n]", "int buf[len]"],
        &["memory", "overflow", "cwe-121"],
        MEMORY_REMEDIATION,
        "A stack buffer is sized at runtime.",
        "Stack clash or overflow when the size is attacker-controlled."
    ),
    pat!(
        "QS-VULN-024",
        "Format string from variable",
        "memory",
        High,
        &["printf(user", "printf(buf", "fprintf(stderr, "],
        &["memory", "format-string", "cwe-134"],
        MEMORY_REMEDIATION,
        "A format argument is a variable rather than a literal.",
        "Memory disclosure and write primitives through crafted format specifiers."
    ),
    // ------------------------------------------------------------- memory Rust
    pat!(
        "QS-VULN-025",
        "Unsafe block in Rust",
        "unsafe-rust",
        High,
        &["unsafe {"],
        &["memory", "unsafe", "rust", "cwe-758"],
        MEMORY_REMEDIATION,
        "An `unsafe` block bypasses the borrow checker.",
        "The safety invariant is now the author's responsibility; soundness must be argued and tested."
    ),
    pat!(
        "QS-VULN-026",
        "Unchecked transmute / pointer cast",
        "unsafe-rust",
        High,
        &[
            "std::mem::transmute",
            "from_raw_parts",
            "as *mut ",
            "as *const "
        ],
        &["memory", "unsafe", "rust", "cwe-704"],
        MEMORY_REMEDIATION,
        "A raw pointer or type reinterpretation appears in source.",
        "Type confusion, aliasing violations and out-of-bounds access if sizes or lifetimes are wrong."
    ),
    pat!(
        "QS-VULN-027",
        "Mutable static state",
        "unsafe-rust",
        Medium,
        &["static mut ", "lazy_static! {"],
        &["concurrency", "rust", "cwe-362"],
        MEMORY_REMEDIATION,
        "Mutable global state is declared.",
        "Data races and torn reads under concurrency unless synchronised correctly."
    ),
    pat!(
        "QS-VULN-028",
        "Panic on untrusted input",
        "unsafe-rust",
        Low,
        &[".unwrap()", ".expect(\""],
        &["robustness", "rust", "cwe-617"],
        MEMORY_REMEDIATION,
        "A `Result`/`Option` is unwrapped rather than handled.",
        "Remote denial of service wherever the panic is reachable from untrusted input."
    ),
    // ------------------------------------------------------------------- tls
    pat!(
        "QS-VULN-029",
        "TLS verification disabled",
        "tls",
        Critical,
        &[
            "verify=false",
            "verify_ssl = false",
            "insecure_skip_verify",
            "rejectunauthorized: false",
            "verify_mode = ssl.cert_none",
            "curlopt_ssl_verifypeer, 0"
        ],
        &["tls", "mitm", "cwe-295"],
        TLS_REMEDIATION,
        "Certificate or hostname verification is explicitly disabled.",
        "Any network attacker can intercept and modify traffic end-to-end."
    ),
    pat!(
        "QS-VULN-030",
        "TLS version floor removed",
        "tls",
        Medium,
        &[
            "tls_version = ssl.tlsversion_ssl",
            "min_version=ssl.tlsversion_tlsv1",
            "sslv2",
            "sslv3"
        ],
        &["tls", "downgrade", "cwe-326"],
        TLS_REMEDIATION,
        "An obsolete TLS/SSL protocol version is selected or permitted.",
        "Protocol downgrade and known-plaintext attacks against the record layer."
    ),
    pat!(
        "QS-VULN-031",
        "Certificate validation helper bypass",
        "tls",
        High,
        &[
            "check_server_identity: false",
            "danger_accept_invalid_certs",
            "danger_accept_invalid_hostnames"
        ],
        &["tls", "mitm", "cwe-295"],
        TLS_REMEDIATION,
        "A client is configured to accept invalid certificates or hostnames.",
        "Undetectable interception of all traffic from this client."
    ),
    // ------------------------------------------------------------------ auth
    pat!(
        "QS-VULN-032",
        "JWT algorithm not enforced",
        "auth",
        Critical,
        &[
            "algorithms: [\"none\"]",
            "alg: none",
            "algorithms=[\"none\"]",
            "verify_signature: false"
        ],
        &["auth", "jwt", "cwe-347"],
        AUTH_REMEDIATION,
        "JWT verification accepts the `none` algorithm or disables signature checks.",
        "Complete authentication bypass by forging an unsecured token."
    ),
    pat!(
        "QS-VULN-033",
        "JWT decoded without verification",
        "auth",
        High,
        &["jwt.decode(", "jwt.decode(token", "parseunsigned"],
        &["auth", "jwt", "cwe-347"],
        AUTH_REMEDIATION,
        "A token is decoded without a verified signature path.",
        "Trusting an unauthenticated claim set, typically leading to privilege escalation."
    ),
    pat!(
        "QS-VULN-034",
        "Trusting client-supplied identity",
        "auth",
        High,
        &["x-forwarded-for", "x-user-id", "x-role", "req.headers[\"x-"],
        &["auth", "spoofing", "cwe-290"],
        AUTH_REMEDIATION,
        "A security decision depends on a client-controlled header.",
        "Identity or privilege spoofing by any client able to set that header."
    ),
    pat!(
        "QS-VULN-035",
        "Non-constant-time secret comparison",
        "auth",
        Medium,
        &["== secret", "== token", "equals(token", "memcmp("],
        &["auth", "timing", "cwe-208"],
        AUTH_REMEDIATION,
        "A secret is compared with an ordinary equality or early-exit comparison.",
        "Timing side channel that can leak the secret and MAC bytes over many requests."
    ),
    // -------------------------------------------------------- deserialization
    pat!(
        "QS-VULN-036",
        "Unsafe native deserialization",
        "deserialization",
        Critical,
        &[
            "pickle.loads",
            "pickle.load(",
            "yaml.load(",
            "unserialize(",
            "objectinputstream",
            "marshal.loads"
        ],
        &["deserialization", "rce", "cwe-502"],
        DESERIALIZE_REMEDIATION,
        "A dynamic or native deserializer processes untrusted bytes.",
        "Remote code execution in most runtimes with a usable gadget chain."
    ),
    pat!(
        "QS-VULN-037",
        "Permissive XML parser",
        "deserialization",
        High,
        &[
            "xmlparser(",
            "documentbuilderfactory",
            "libxml_disable_entity_loader",
            "resolve_entities"
        ],
        &["xxe", "cwe-611"],
        DESERIALIZE_REMEDIATION,
        "An XML parser is configured without explicit entity and DTD restrictions.",
        "XML external entity expansion: file disclosure, SSRF and denial of service."
    ),
    // ------------------------------------------------------------- crypto weak
    pat!(
        "QS-VULN-038",
        "AES ECB mode",
        "crypto-weak",
        High,
        &[
            "aes/ecb",
            "aes.ecb",
            "mode_ecb",
            "cipher.getinstance(\"aes/ecb"
        ],
        &["crypto", "cwe-327"],
        WEAK_CRYPTO_REMEDIATION,
        "AES is used in ECB mode.",
        "Deterministic ciphertext reveals plaintext structure and enables block splicing."
    ),
    pat!(
        "QS-VULN-039",
        "Static or zero initialisation vector",
        "crypto-weak",
        High,
        &[
            "iv = [0u8",
            "iv = zeros",
            "iv: \"0000000000000000",
            "iv = b\"\\x00"
        ],
        &["crypto", "cwe-329"],
        WEAK_CRYPTO_REMEDIATION,
        "A fixed or all-zero IV is used with a block cipher mode.",
        "Keystream reuse across messages, enabling plaintext recovery."
    ),
    pat!(
        "QS-VULN-040",
        "Hardcoded symmetric key",
        "crypto-weak",
        Critical,
        &[
            "key = b\"",
            "encryption_key = \"",
            "aes_key = \"",
            "secret_key = \""
        ],
        &["crypto", "cwe-321"],
        WEAK_CRYPTO_REMEDIATION,
        "A symmetric key or key material literal is assigned in source.",
        "All data protected by that key is readable by anyone with repository access."
    ),
    pat!(
        "QS-VULN-041",
        "Insecure randomness for security value",
        "crypto-weak",
        High,
        &[
            "math.random()",
            "random.random(",
            "new random(",
            "rand::thread_rng",
            "java.util.random"
        ],
        &["crypto", "rng", "cwe-338"],
        WEAK_CRYPTO_REMEDIATION,
        "A non-cryptographic PRNG is used where unpredictability matters.",
        "Predictable keys, nonces, session identifiers or reset tokens."
    ),
    pat!(
        "QS-VULN-042",
        "Password hashing with a fast hash",
        "crypto-weak",
        Critical,
        &[
            "md5(password",
            "sha1(password",
            "sha256(password",
            "md5(pass",
            "hashlib.md5"
        ],
        &["crypto", "password", "cwe-916"],
        WEAK_CRYPTO_REMEDIATION,
        "A password is hashed with a fast general-purpose digest.",
        "Offline cracking at billions of guesses per second once the database leaks."
    ),
    pat!(
        "QS-VULN-043",
        "Low PBKDF2 iteration count",
        "crypto-weak",
        Medium,
        &[
            "iterations=1000",
            "iterations: 1000",
            "pbkdf2(1000",
            "iterations=10000"
        ],
        &["crypto", "password", "cwe-916"],
        WEAK_CRYPTO_REMEDIATION,
        "A key-derivation iteration count below current guidance is configured.",
        "Cheaper offline recovery of the protected passwords or keys."
    ),
    pat!(
        "QS-VULN-044",
        "Deterministic ECDSA nonce",
        "crypto-weak",
        Critical,
        &[
            "nonce = 1",
            "k = 1",
            "fixed_nonce",
            "static nonce",
            "nonce: constant"
        ],
        &["crypto", "ecdsa", "cwe-330"],
        CHAIN_REMEDIATION,
        "A signing nonce appears fixed or derived from a constant.",
        "Private-key recovery from two signatures sharing a nonce."
    ),
    // ------------------------------------------------------- consensus / chain
    pat!(
        "QS-VULN-045",
        "Cache key without length delimiters",
        "consensus",
        High,
        &[
            "cache.get(",
            "cache.set(",
            "sigcache",
            "signature cache",
            "getcache"
        ],
        &["consensus", "cache", "cwe-1289", "incident-root-cause"],
        CONSENSUS_REMEDIATION,
        "A verification cache is keyed by concatenated variable-length fields. Without explicit lengths or a length-prefixed hasher, distinct inputs can produce the same key.",
        "Acceptance of an unverified proof or signature on a cache hit; this is the Elements rangeproof-cache defect class."
    ),
    pat!(
        "QS-VULN-046",
        "32-bit file or memory position",
        "consensus",
        Medium,
        &["flatfilepos", "uint32_t npos", "int npos", "u32 pos"],
        &["consensus", "overflow", "cwe-190"],
        CONSENSUS_REMEDIATION,
        "A file or buffer offset is stored in a 32-bit field.",
        "Container comparison always-true and offset wrap past 4 GiB, causing the wrong record to be read."
    ),
    pat!(
        "QS-VULN-047",
        "Signature nonce reuse risk",
        "consensus",
        High,
        &["nonce reuse", "reuse_nonce", "reused nonce", "nonce_reuse"],
        &["consensus", "ecdsa", "cwe-330"],
        CHAIN_REMEDIATION,
        "Code or commentary acknowledges nonce reuse as a hazard.",
        "ECDSA/Schnorr key recovery if two signatures ever share a nonce."
    ),
    pat!(
        "QS-VULN-048",
        "Reissuance path without token check",
        "consensus",
        High,
        &["reissuance", "reissue_asset", "issuance_token"],
        &["consensus", "asset", "cwe-863"],
        CONSENSUS_REMEDIATION,
        "An asset reissuance path is present; the authority token must be verified before any output is created.",
        "Unlimited inflation of a confidential asset, directly devaluing every holder."
    ),
    pat!(
        "QS-VULN-049",
        "Blinding factor handling",
        "consensus",
        Medium,
        &[
            "blind(",
            "blinding_factor",
            "blinding_key",
            "rangeproof",
            "surjectionproof"
        ],
        &["consensus", "confidential", "cwe-330"],
        CHAIN_REMEDIATION,
        "Confidential-transaction blinding or rangeproof code is present.",
        "Value leakage or proof malleability if the blinding factor is predictable or reused."
    ),
    pat!(
        "QS-VULN-050",
        "Exposed RPC credential or open bind",
        "consensus",
        Critical,
        &[
            "rpcpassword",
            "rpcuser=",
            "rpcallowip=0.0.0.0",
            "\"rpc_pass\""
        ],
        &["consensus", "rpc", "cwe-798"],
        CONFIG_REMEDIATION,
        "A node RPC password is configured in a file or an RPC listener is open to all addresses.",
        "Full node control, including wallet spends, from any network position reaching the port."
    ),
    pat!(
        "QS-VULN-051",
        "Missing version or feature enforcement",
        "consensus",
        Medium,
        &["check_version(", "min_peer_protocol", "requires_version"],
        &["consensus", "cwe-354"],
        CONSENSUS_REMEDIATION,
        "A protocol or feature version gate appears; verify that unknown and older versions are rejected rather than tolerated.",
        "Downgrade or bypass of a security control by a peer advertising an older version."
    ),
    // ----------------------------------------------------------------- config
    pat!(
        "QS-VULN-052",
        "Wildcard CORS with credentials",
        "config",
        High,
        &[
            "access-control-allow-origin: *",
            "allow_origins=[\"*\"]",
            "cors({origin: true",
            "allow_origins=['*']"
        ],
        &["config", "cors", "cwe-942"],
        CONFIG_REMEDIATION,
        "Cross-origin access is granted to every origin, typically together with credentials.",
        "Any website can drive authenticated requests and read the responses."
    ),
    pat!(
        "QS-VULN-053",
        "Debug mode enabled in configuration",
        "config",
        Medium,
        &[
            "debug = true",
            "debug=true",
            "app.debug = true",
            "flask(debug=true"
        ],
        &["config", "cwe-489"],
        CONFIG_REMEDIATION,
        "A debug mode is enabled in configuration.",
        "Stack traces, secrets and an interactive debugger exposed to unauthenticated users."
    ),
    pat!(
        "QS-VULN-054",
        "Overly permissive file mode",
        "config",
        High,
        &["chmod 777", "chmod -r 777", "mode=0o777", "0o666"],
        &["config", "permissions", "cwe-732"],
        CONFIG_REMEDIATION,
        "A world-writable permission is applied to a file or directory.",
        "Local or container lateral movement through replaced binaries and configuration."
    ),
    pat!(
        "QS-VULN-055",
        "Bind to all interfaces",
        "config",
        Medium,
        &["0.0.0.0:", "host=\"0.0.0.0\"", "listen(0.0.0.0", "[::]"],
        &["config", "exposure", "cwe-1327"],
        CONFIG_REMEDIATION,
        "A service binds to every interface rather than loopback or a named interface.",
        "Unintended network exposure of an administrative or internal service."
    ),
    pat!(
        "QS-VULN-056",
        "Disabled host key or SSH verification",
        "config",
        High,
        &[
            "stricthostkeychecking=no",
            "userknownhostsfile=/dev/null",
            "ssl_verify_none"
        ],
        &["config", "mitm", "cwe-295"],
        TLS_REMEDIATION,
        "SSH or TLS host verification is disabled in a command or configuration.",
        "Transparent interception of deployment and remote-execution traffic."
    ),
    pat!(
        "QS-VULN-057",
        "Secrets passed on the command line",
        "config",
        Medium,
        &["--password ", "--token ", "--api-key "],
        &["config", "secret", "cwe-214"],
        SECRET_REMEDIATION,
        "A credential is passed as a command-line argument.",
        "Disclosure to every local process through the process table and shell history."
    ),
    // --------------------------------------------------------- supply chain
    pat!(
        "QS-VULN-058",
        "Git or branch dependency",
        "supply-chain",
        Medium,
        &[
            "git = \"http",
            "github:",
            "git+https://",
            "branch = \"main\""
        ],
        &["supply-chain", "cwe-829"],
        SUPPLY_REMEDIATION,
        "A dependency resolves from a git remote, branch or path rather than a pinned registry version.",
        "Non-reproducible builds and un-reviewed code executed at build time."
    ),
    pat!(
        "QS-VULN-059",
        "Download-and-execute installer",
        "supply-chain",
        Critical,
        &["curl | bash", "| bash", "| sh", "iex(("],
        &["supply-chain", "rce", "cwe-494"],
        SUPPLY_REMEDIATION,
        "Remote content is piped directly into a shell or interpreter.",
        "Arbitrary code execution from whatever the endpoint returns, with no integrity check."
    ),
    pat!(
        "QS-VULN-060",
        "Unverified artifact download",
        "supply-chain",
        Medium,
        &["urllib.request.urlretrieve", "wget ", "curl -o"],
        &["supply-chain", "cwe-494"],
        SUPPLY_REMEDIATION,
        "An artifact is downloaded without a checksum or signature check at the call site.",
        "Tampered dependency installed and executed in the build or runtime environment."
    ),
];
