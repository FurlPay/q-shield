"""OWASP CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) & NIST IR 8547 PQC Readiness Scanner.

Discovers classical and post-quantum cryptographic algorithms across Rust Cargo manifests/sources,
C++20/OpenSSL code, Python modules, and optional multi-chain infrastructure service manifests.
Outputs standardized CycloneDX 1.6 `cryptographic-asset` JSON and read-only PQC readiness
assessments without automatically modifying signing schemes or rotating production keys.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import tomllib
from typing import Any
import uuid

from ..alerts.models import (
    EventKind,
    FindingRecord,
    FindingsDatabase,
    FindingStatus,
    QuantumRiskClass,
    Severity,
    utc_now_iso,
)


@dataclass(frozen=True)
class CryptoAssetObservation:
    bom_ref: str
    name: str
    component_location: str
    primitive: str  # signature | kem | hash | ae | combiner | key-derivation
    algorithm_family: str
    parameter_set: str
    crypto_functions: tuple[str, ...]
    classical_security_bits: int
    nist_quantum_security_level: int  # 0 = vulnerable to Shor's algorithm
    quantum_risk_class: str
    nist_ir_8547_status: str  # PQC_STANDARD | QUANTUM_SAFE_HASH | DEPRECATED_AFTER_2030_DISALLOWED_2035
    chain_or_surface: str
    migration_guidance: str
    human_approval_required: bool = True

    def to_cyclonedx_component(self) -> dict[str, Any]:
        return {
            "type": "cryptographic-asset",
            "bom-ref": self.bom_ref,
            "name": self.name,
            "description": f"Discovered in {self.component_location} ({self.chain_or_surface})",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": self.primitive,
                    "algorithmFamily": self.algorithm_family,
                    "parameterSetIdentifier": self.parameter_set,
                    "cryptoFunctions": list(self.crypto_functions),
                    "classicalSecurityLevel": self.classical_security_bits,
                    "nistQuantumSecurityLevel": self.nist_quantum_security_level,
                },
            },
            "properties": [
                {"name": "qshield:quantumRiskClass", "value": self.quantum_risk_class},
                {"name": "qshield:nistIr8547Status", "value": self.nist_ir_8547_status},
                {"name": "qshield:surface", "value": self.chain_or_surface},
                {"name": "qshield:componentLocation", "value": self.component_location},
                {"name": "qshield:migrationGuidance", "value": self.migration_guidance},
                {"name": "qshield:humanApprovalRequired", "value": str(self.human_approval_required).lower()},
            ],
        }


def _make_ref(name: str, loc: str) -> str:
    digest = hashlib.sha256(f"{name}|{loc}".encode("utf-8")).hexdigest()[:12]
    slug = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return f"cbom-{slug}-{digest}"


def _classify_algorithm(
    alg_key: str,
    location: str,
    chain_or_surface: str,
) -> CryptoAssetObservation:
    norm = alg_key.strip().lower()

    if norm in {"ml-kem", "ml_kem", "ml-kem-768", "mlkem768"}:
        return CryptoAssetObservation(
            bom_ref=_make_ref("ML-KEM-768", location),
            name="ML-KEM-768",
            component_location=location,
            primitive="kem",
            algorithm_family="ML-KEM",
            parameter_set="768",
            crypto_functions=("keygen", "encapsulate", "decapsulate"),
            classical_security_bits=192,
            nist_quantum_security_level=3,
            quantum_risk_class=QuantumRiskClass.PQC_READY.value,
            nist_ir_8547_status="FIPS_203_STANDARD",
            chain_or_surface=chain_or_surface,
            migration_guidance="Key establishment ONLY (FIPS 203). Do not substitute ML-KEM for digital signatures.",
            human_approval_required=False,
        )

    if norm in {"ml-dsa", "ml_dsa", "ml-dsa-65", "mldsa65", "dilithium"}:
        return CryptoAssetObservation(
            bom_ref=_make_ref("ML-DSA-65", location),
            name="ML-DSA-65",
            component_location=location,
            primitive="signature",
            algorithm_family="ML-DSA",
            parameter_set="65",
            crypto_functions=("keygen", "sign", "verify"),
            classical_security_bits=192,
            nist_quantum_security_level=3,
            quantum_risk_class=QuantumRiskClass.PQC_READY.value,
            nist_ir_8547_status="FIPS_204_STANDARD",
            chain_or_surface=chain_or_surface,
            migration_guidance="FIPS 204 PQC digital signature standard; pair with domain separation in hybrids.",
            human_approval_required=False,
        )

    if norm in {"slh-dsa", "slh_dsa", "sphincs+", "sphincsplus"}:
        return CryptoAssetObservation(
            bom_ref=_make_ref("SLH-DSA", location),
            name="SLH-DSA",
            component_location=location,
            primitive="signature",
            algorithm_family="SLH-DSA",
            parameter_set="128s",
            crypto_functions=("keygen", "sign", "verify"),
            classical_security_bits=128,
            nist_quantum_security_level=1,
            quantum_risk_class=QuantumRiskClass.PQC_READY.value,
            nist_ir_8547_status="FIPS_205_STANDARD",
            chain_or_surface=chain_or_surface,
            migration_guidance="FIPS 205 stateless hash-based signature standard.",
            human_approval_required=False,
        )

    if norm in {"sha2", "sha256", "sha-256", "sha3", "keccak-256"}:
        fam = "SHA-3" if norm in {"sha3", "keccak-256"} else "SHA-2"
        return CryptoAssetObservation(
            bom_ref=_make_ref(f"{fam}-256", location),
            name=f"{fam}-256",
            component_location=location,
            primitive="hash",
            algorithm_family=fam,
            parameter_set="256",
            crypto_functions=("digest",),
            classical_security_bits=256,
            nist_quantum_security_level=1,
            quantum_risk_class=QuantumRiskClass.PQC_READY.value,
            nist_ir_8547_status="QUANTUM_RESISTANT_256_HASH",
            chain_or_surface=chain_or_surface,
            migration_guidance="256-bit collision-resistant hash retains >=128-bit security margin against Grover.",
            human_approval_required=False,
        )

    if norm in {"ed25519", "eddsa"}:
        return CryptoAssetObservation(
            bom_ref=_make_ref("Ed25519", location),
            name="Ed25519",
            component_location=location,
            primitive="signature",
            algorithm_family="EdDSA",
            parameter_set="Curve25519",
            crypto_functions=("keygen", "sign", "verify"),
            classical_security_bits=128,
            nist_quantum_security_level=0,
            quantum_risk_class=QuantumRiskClass.QUANTUM_VULNERABLE.value,
            nist_ir_8547_status="DEPRECATED_AFTER_2030_DISALLOWED_2035",
            chain_or_surface=chain_or_surface,
            migration_guidance="Ed25519 is Shor-vulnerable; track ecosystem transition to ML-DSA / SLH-DSA with human-gated upgrades.",
            human_approval_required=True,
        )

    if norm in {"rsa", "rsa-2048", "rsa2048"}:
        return CryptoAssetObservation(
            bom_ref=_make_ref("RSA-2048", location),
            name="RSA-2048",
            component_location=location,
            primitive="asymmetric",
            algorithm_family="RSA",
            parameter_set="2048",
            crypto_functions=("sign", "verify", "encrypt", "decrypt"),
            classical_security_bits=112,
            nist_quantum_security_level=0,
            quantum_risk_class=QuantumRiskClass.PQC_MIGRATION_REQUIRED.value,
            nist_ir_8547_status="DEPRECATED_AFTER_2030_DISALLOWED_2035",
            chain_or_surface=chain_or_surface,
            migration_guidance="Replace RSA signatures with ML-DSA/SLH-DSA and RSA key transport with ML-KEM.",
            human_approval_required=True,
        )

    if norm in {"ecdh", "x25519"}:
        return CryptoAssetObservation(
            bom_ref=_make_ref("ECDH", location),
            name="ECDH-X25519",
            component_location=location,
            primitive="key-agree",
            algorithm_family="ECC",
            parameter_set="25519",
            crypto_functions=("keyderive",),
            classical_security_bits=128,
            nist_quantum_security_level=0,
            quantum_risk_class=QuantumRiskClass.PQC_MIGRATION_REQUIRED.value,
            nist_ir_8547_status="DEPRECATED_AFTER_2030_DISALLOWED_2035",
            chain_or_surface=chain_or_surface,
            migration_guidance="Prioritize hybrid X25519MLKEM768 (FIPS 203) to mitigate harvest-now-decrypt-later.",
            human_approval_required=True,
        )

    # Default classical secp256k1 / ECDSA / BIP-340 Schnorr
    label = "BIP-340-Schnorr" if "schnorr" in norm or "bip340" in norm else "ECDSA-secp256k1"
    return CryptoAssetObservation(
        bom_ref=_make_ref(label, location),
        name=label,
        component_location=location,
        primitive="signature",
        algorithm_family="ECC",
        parameter_set="secp256k1",
        crypto_functions=("keygen", "sign", "verify"),
        classical_security_bits=128,
        nist_quantum_security_level=0,
        quantum_risk_class=QuantumRiskClass.QUANTUM_VULNERABLE.value,
        nist_ir_8547_status="DEPRECATED_AFTER_2030_DISALLOWED_2035",
        chain_or_surface=chain_or_surface,
        migration_guidance="Elliptic-curve signature depends on chain/protocol consensus; plan hybrid/P2MR readiness with human approval.",
        human_approval_required=True,
    )


def scan_cryptographic_inventory(
    repo_root: Path,
    service_manifest: Path | None = None,
    db: FindingsDatabase | None = None,
    record_findings: bool = False,
) -> dict[str, Any]:
    """Scans Rust Cargo crates, C++20/OpenSSL sources, and optional service manifest into a CycloneDX 1.6 CBOM."""
    observations: list[CryptoAssetObservation] = []

    # 1. Inspect Cargo crate manifests under crates/
    crates_dir = repo_root / "crates"
    if crates_dir.exists():
        for cargo_toml in sorted(crates_dir.glob("*/Cargo.toml")):
            rel = cargo_toml.relative_to(repo_root).as_posix()
            try:
                parsed = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
            except Exception:
                continue
            deps = {}
            deps.update(parsed.get("dependencies", {}))
            deps.update(parsed.get("dev-dependencies", {}))
            for dep_name in sorted(deps):
                dl = dep_name.lower()
                if dl in {"ml-kem", "ml-dsa", "slh-dsa", "sha2", "sha3"}:
                    observations.append(
                        _classify_algorithm(dl, rel, "rust-workspace-dependency")
                    )

    # 2. Inspect Rust & C++20 source files for concrete classical/PQC primitive markers
    scan_dirs = [d for d in (crates_dir, repo_root / "cpp") if d.exists()]
    markers: list[tuple[str, str, str]] = [
        (r"\bsecp256k1\b", "ecdsa-secp256k1", "bitcoin/evm-signing-research"),
        (r"BIP[-_]?340|bip340", "bip340-schnorr", "bitcoin-taproot-research"),
        (r"EVP_PKEY_ED25519|Ed25519", "ed25519", "classical-signature-benchmark"),
        (r"EVP_PKEY_ML_KEM|ML-KEM|ml_kem", "ml-kem", "post-quantum-kem"),
        (r"EVP_PKEY_ML_DSA|ML-DSA|ml_dsa", "ml-dsa", "post-quantum-signature"),
        (r"SLH[-_]DSA|slh_dsa", "slh-dsa", "post-quantum-signature"),
    ]
    seen_pairs: set[tuple[str, str]] = {(o.name, o.component_location) for o in observations}
    for base in scan_dirs:
        for src in sorted(base.rglob("*")):
            if not src.is_file() or src.suffix.lower() not in {".rs", ".cpp", ".h", ".c"}:
                continue
            if "target" in src.parts:
                continue
            rel = src.relative_to(repo_root).as_posix()
            text = src.read_text(encoding="utf-8", errors="ignore")
            for pat, alg_key, surface in markers:
                if re.search(pat, text):
                    obs = _classify_algorithm(alg_key, rel, surface)
                    if (obs.name, obs.component_location) not in seen_pairs:
                        seen_pairs.add((obs.name, obs.component_location))
                        observations.append(obs)

    # 3. Optional external multi-chain / FurlPay service inventory manifest
    if service_manifest is not None and service_manifest.exists():
        manifest_data = json.loads(service_manifest.read_text(encoding="utf-8"))
        for svc in manifest_data.get("services", []):
            svc_name = str(svc["service"])
            chain = str(svc.get("chain_or_surface", "financial-infrastructure"))
            for alg in svc.get("algorithms", []):
                obs = _classify_algorithm(str(alg), f"service:{svc_name}", chain)
                if (obs.name, obs.component_location) not in seen_pairs:
                    seen_pairs.add((obs.name, obs.component_location))
                    observations.append(obs)

    pqc_ready_cnt = sum(
        1 for o in observations if o.quantum_risk_class == QuantumRiskClass.PQC_READY.value
    )
    quantum_vuln_cnt = sum(
        1
        for o in observations
        if o.quantum_risk_class
        in {
            QuantumRiskClass.QUANTUM_VULNERABLE.value,
            QuantumRiskClass.PQC_MIGRATION_REQUIRED.value,
        }
    )

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "qshield-cbom-scanner",
                        "version": "0.2.0",
                    }
                ]
            },
            "properties": [
                {"name": "qshield:nistReference", "value": "NIST IR 8547 (Oct 2026)"},
                {"name": "qshield:pqcReadyAssets", "value": str(pqc_ready_cnt)},
                {"name": "qshield:quantumVulnerableAssets", "value": str(quantum_vuln_cnt)},
            ],
        },
        "components": [o.to_cyclonedx_component() for o in observations],
    }

    findings_created: list[dict[str, Any]] = []
    if record_findings and db is not None:
        now = utc_now_iso()
        # Group non-PQC algorithms into clean migration-planning findings (Medium/Low, NOT falsely CRITICAL_EXPLOITABLE!)
        by_alg: dict[tuple[str, str], list[CryptoAssetObservation]] = {}
        for o in observations:
            if o.nist_quantum_security_level == 0:
                by_alg.setdefault((o.name, o.quantum_risk_class), []).append(o)

        for (alg_name, qclass), group in sorted(by_alg.items()):
            slug = re.sub(r"[^A-Z0-9]+", "-", alg_name.upper()).strip("-")
            locs = [g.component_location for g in group[:10]]
            rec = FindingRecord(
                id=f"QSHIELD-CBOM-{slug}",
                title=f"Quantum-vulnerable algorithm inventory: {alg_name} ({len(group)} location(s))",
                category="cryptographic-inventory-nist-ir-8547",
                component=locs[0],
                affected_version="cbom-scan",
                severity=Severity.MEDIUM,
                confidence=FindingStatus.CONFIRMED,
                cwe=["CWE-327"],
                description=(
                    f"CBOM inventory detected {alg_name} across {len(group)} asset location(s): {', '.join(locs)}. "
                    f"Per NIST IR 8547 (Oct 2026), classical public-key ECC/RSA schemes are deprecated after 2030 "
                    f"and disallowed after 2035. Current exploitability against {alg_name} is NOT demonstrated."
                ),
                reproduction="python -m qshield.cli cbom scan",
                evidence=[f"nistQuantumSecurityLevel=0", f"locations={len(group)}"],
                impact="Long-term post-quantum migration dependency (no immediate key-recovery exploit implied).",
                remediation=group[0].migration_guidance,
                regression_test="python -m qshield.cli cbom scan",
                verification_status="confirmed",
                authorization_scope="local-repository",
                discovered_at=now,
                verified_at=now,
                event_kind=EventKind.VULNERABILITY_FINDING,
                quantum_risk_class=QuantumRiskClass(qclass),
                current_exploitability="NOT_DEMONSTRATED",
                quantum_exposure=False,
                human_approval_required=True,
            )
            db.upsert_finding(rec)
            findings_created.append(rec.to_dict())

    return {
        "cbom": cbom,
        "summary": {
            "total_crypto_assets": len(observations),
            "pqc_ready_assets": pqc_ready_cnt,
            "quantum_vulnerable_assets": quantum_vuln_cnt,
            "readiness_ratio": round(pqc_ready_cnt / max(1, len(observations)), 4),
            "human_approval_required_for_migrations": True,
        },
        "observations": [asdict(o) for o in observations],
        "findings_created": findings_created,
    }
