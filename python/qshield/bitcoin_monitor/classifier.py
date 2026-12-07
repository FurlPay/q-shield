"""Bitcoin ScriptPubKey & Spending-Witness Quantum Exposure Classifier (Rules 015-022)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib


class ScriptExposureType(str, Enum):
    P2PK = "P2PK"
    P2TR = "P2TR"
    P2MS = "P2MS"
    P2PKH = "P2PKH"
    P2WPKH = "P2WPKH"
    P2SH = "P2SH"
    P2WSH = "P2WSH"
    P2MR_RESEARCH = "P2MR_RESEARCH"
    OP_RETURN = "OP_RETURN"
    NON_STANDARD = "NON_STANDARD"

    @property
    def exposed_at_rest(self) -> bool:
        return self in {ScriptExposureType.P2PK, ScriptExposureType.P2TR, ScriptExposureType.P2MS}

    @property
    def rule_id(self) -> str:
        return {
            ScriptExposureType.P2PK: "015",
            ScriptExposureType.P2PKH: "016",
            ScriptExposureType.P2WPKH: "016",
            ScriptExposureType.P2TR: "019",
            ScriptExposureType.P2MS: "020",
            ScriptExposureType.P2SH: "021",
            ScriptExposureType.P2WSH: "021",
        }.get(self, "000")


@dataclass(frozen=True)
class ScriptClassification:
    script_type: ScriptExposureType
    exposed_at_rest: bool
    rule_id: str
    extracted_pubkeys_hex: tuple[str, ...]
    script_hash_hex: str | None = None


def is_valid_secp256k1_pubkey_encoding(raw: bytes) -> bool:
    if len(raw) == 33:
        return raw[0] in (0x02, 0x03)
    if len(raw) == 65:
        return raw[0] == 0x04
    return False


def _parse_bare_multisig_pubkeys(script: bytes) -> tuple[str, ...] | None:
    if len(script) < 4 or script[-1] != 0xAE:
        return None
    m_op, n_op = script[0], script[-2]
    if not (0x51 <= m_op <= 0x60) or not (0x51 <= n_op <= 0x60):
        return None
    m = m_op - 0x50
    n = n_op - 0x50
    if m == 0 or m > n:
        return None
    pos = 1
    end = len(script) - 2
    keys: list[str] = []
    while pos < end:
        length = script[pos]
        pos += 1
        if length not in (33, 65) or pos + length > end:
            return None
        pk = script[pos : pos + length]
        if not is_valid_secp256k1_pubkey_encoding(pk):
            return None
        keys.append(pk.hex())
        pos += length
    if pos == end and len(keys) == n:
        return tuple(keys)
    return None


def classify_script_pubkey(script: bytes) -> ScriptClassification:
    if len(script) == 34 and script[0] == 0x51 and script[1] == 0x20:
        return ScriptClassification(
            script_type=ScriptExposureType.P2TR,
            exposed_at_rest=True,
            rule_id="019",
            extracted_pubkeys_hex=(script[2:34].hex(),),
        )
    if len(script) == 34 and script[0] == 0x52 and script[1] == 0x20:
        return ScriptClassification(
            script_type=ScriptExposureType.P2MR_RESEARCH,
            exposed_at_rest=False,
            rule_id="000",
            extracted_pubkeys_hex=(),
            script_hash_hex=script[2:34].hex(),
        )
    if len(script) == 22 and script[0] == 0x00 and script[1] == 0x14:
        return ScriptClassification(
            script_type=ScriptExposureType.P2WPKH,
            exposed_at_rest=False,
            rule_id="016",
            extracted_pubkeys_hex=(),
            script_hash_hex=script[2:22].hex(),
        )
    if len(script) == 34 and script[0] == 0x00 and script[1] == 0x20:
        return ScriptClassification(
            script_type=ScriptExposureType.P2WSH,
            exposed_at_rest=False,
            rule_id="021",
            extracted_pubkeys_hex=(),
            script_hash_hex=script[2:34].hex(),
        )
    if (
        len(script) == 25
        and script[0] == 0x76
        and script[1] == 0xA9
        and script[2] == 0x14
        and script[23] == 0x88
        and script[24] == 0xAC
    ):
        return ScriptClassification(
            script_type=ScriptExposureType.P2PKH,
            exposed_at_rest=False,
            rule_id="016",
            extracted_pubkeys_hex=(),
            script_hash_hex=script[3:23].hex(),
        )
    if len(script) == 23 and script[0] == 0xA9 and script[1] == 0x14 and script[22] == 0x87:
        return ScriptClassification(
            script_type=ScriptExposureType.P2SH,
            exposed_at_rest=False,
            rule_id="021",
            extracted_pubkeys_hex=(),
            script_hash_hex=script[2:22].hex(),
        )
    if ((len(script) == 35 and script[0] == 33) or (len(script) == 67 and script[0] == 65)) and script[-1] == 0xAC:
        pk = script[1:-1]
        if is_valid_secp256k1_pubkey_encoding(pk):
            return ScriptClassification(
                script_type=ScriptExposureType.P2PK,
                exposed_at_rest=True,
                rule_id="015",
                extracted_pubkeys_hex=(pk.hex(),),
            )
    if script and script[0] == 0x6A:
        return ScriptClassification(
            script_type=ScriptExposureType.OP_RETURN,
            exposed_at_rest=False,
            rule_id="000",
            extracted_pubkeys_hex=(),
        )
    if len(script) >= 37 and 0x51 <= script[0] <= 0x60 and script[-1] == 0xAE:
        keys = _parse_bare_multisig_pubkeys(script)
        if keys:
            return ScriptClassification(
                script_type=ScriptExposureType.P2MS,
                exposed_at_rest=True,
                rule_id="020",
                extracted_pubkeys_hex=keys,
            )
    return ScriptClassification(
        script_type=ScriptExposureType.NON_STANDARD,
        exposed_at_rest=False,
        rule_id="000",
        extracted_pubkeys_hex=(),
    )


def classify_script_pubkey_hex(script_hex: str) -> ScriptClassification:
    return classify_script_pubkey(bytes.fromhex(script_hex.strip()))


def _scan_script_pushes_for_pubkeys(script: bytes, out: list[str]) -> None:
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            length = op
            if i + length <= n:
                sl = script[i : i + length]
                if is_valid_secp256k1_pubkey_encoding(sl):
                    out.append(sl.hex())
                if length >= 35 and 0xAC in sl:
                    out.extend(classify_script_pubkey(sl).extracted_pubkeys_hex)
            i += length
        elif op == 0x4C and i < n:
            length = script[i]
            i += 1 + length
        elif op == 0x4D and i + 1 < n:
            length = int.from_bytes(script[i : i + 2], "little")
            i += 2 + length
        elif op == 0x4E and i + 3 < n:
            length = int.from_bytes(script[i : i + 4], "little")
            i += 4 + length


def extract_revealed_pubkeys_from_spend(
    script_sig_hex: str | None = None,
    witness_hex: list[str] | tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    found: list[str] = []
    for item in witness_hex or ():
        try:
            raw = bytes.fromhex(item.strip())
        except ValueError:
            continue
        if is_valid_secp256k1_pubkey_encoding(raw):
            found.append(raw.hex())
        else:
            _scan_script_pushes_for_pubkeys(raw, found)

    if script_sig_hex:
        try:
            raw_ss = bytes.fromhex(script_sig_hex.strip())
            _scan_script_pushes_for_pubkeys(raw_ss, found)
        except ValueError:
            pass

    return tuple(sorted(set(found)))


def canonical_x_only_key(pubkey_hex: str) -> str:
    norm = pubkey_hex.strip().lower()
    try:
        raw = bytes.fromhex(norm)
    except ValueError:
        raw = b""
    if len(raw) == 32:
        return norm
    if len(raw) in (33, 65) and is_valid_secp256k1_pubkey_encoding(raw):
        return raw[1:33].hex()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()
