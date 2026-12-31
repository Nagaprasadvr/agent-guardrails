"""Claude Code UserPromptSubmit hook: blocks a prompt that seems to contain a secret.

Exit code 2 stops the prompt before it is sent. Messages name the kind of secret, never its value.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

BYPASS = "#not-secret"

TOKENS: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(pattern))
    for name, pattern in [
        ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:\s|\\n)*[A-Za-z0-9+/]{20}"),
        ("GitHub token", r"\b(?:gh[opusr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40})"),
        ("Anthropic or OpenAI key", r"\bsk-[A-Za-z0-9_-]{32}"),
        ("AWS access key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        ("Google API key", r"\bAIza[A-Za-z0-9_-]{35}"),
        ("Slack token", r"\bxox[abeoprs]-[A-Za-z0-9-]{20}"),
        ("Stripe key", r"\b[rs]k_live_[A-Za-z0-9]{20}"),
        ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20}"),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36}"),
        ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20}"),
        ("bearer token", r"\b(?i:bearer)\s+[A-Za-z0-9._~+/-]{20}"),
        ("age key", r"\bAGE-SECRET-KEY-1[A-Z0-9]{20}"),
        ("BIP-32 private key", r"\bxprv[1-9A-HJ-NP-Za-km-z]{100}"),
        ("RPC URL key", r"\b(?:quiknode\.pro|alchemy\.com/v2)/[A-Za-z0-9_-]{20}"),
        ("password in a URL", r"://[^\s:@/]+:(?!password@)[^\s@/]{8,}@(?!localhost|127\.0\.0\.1)"),
        ("secret byte array", r"(?i:secret|private|seed)[\w-]{0,40}[\"'`]?\s*[:=]\s*\[\s*(?:\d{1,3}\s*,\s*){31}"),
    ]
]

# `NAME=value` where the name says secret. A value followed by "(" is a function call.
LABELLED = re.compile(
    r"(?<![\w-])((?:(?:public|verifying)\s+)?[\w-]{0,40}(?:key|secret|seed|token|passw(?:or)?d))"
    r"[\"'`]?\s*[:=]\s*[\"'`]?([\w+/=.-]{20,})(?![\w+/=.(-])",
    re.IGNORECASE,
)
PUBLIC_NAME = re.compile(r"(?:pub(?:lic)?|verif(?:y|ying|ication))[\s_-]?key", re.IGNORECASE)
SECRET_NAME = re.compile(r"secret|priv|passw", re.IGNORECASE)
SOLANA_ADDRESS = re.compile(r"[1-9A-HJ-NP-Za-km-z]{43,44}")


def has_labelled_secret(text: str) -> bool:
    for name, value in LABELLED.findall(text):
        if PUBLIC_NAME.search(name):
            continue
        # `token: <mint address>` is public; `secret: <same length>` is not.
        if SOLANA_ADDRESS.fullmatch(value) and not SECRET_NAME.search(name):
            continue
        # Three digits tell a value from a code identifier.
        if sum(c.isdigit() for c in value) >= 3:
            return True
    return False


# Ed25519 public key derivation, from RFC 8032 section 6. Not constant-time: it only recognizes
# keys that were just pasted, so never reuse it to sign.
Point = tuple  # (X, Y, Z, T) in extended coordinates
P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
BASE_X = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BASE_Y = 46316835694926478169428394003475163141307993866256225615783033603165251855960
BASE: Point = (BASE_X, BASE_Y, 1, BASE_X * BASE_Y % P)


def add_points(p: Point, q: Point) -> Point:
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def ed25519_public_key(seed: bytes) -> bytes:
    scalar = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    scalar = scalar & ((1 << 254) - 8) | (1 << 254)
    result: Point = (0, 1, 1, 0)
    addend = BASE
    while scalar:
        if scalar & 1:
            result = add_points(result, addend)
        addend = add_points(addend, addend)
        scalar >>= 1
    z_inverse = pow(result[2], P - 2, P)
    x, y = result[0] * z_inverse % P, result[1] * z_inverse % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_to_64_bytes(text: str) -> bytes | None:
    value = 0
    for char in text:
        value = value * 58 + BASE58.index(char)
    return value.to_bytes(64, "big") if value < 1 << 512 else None


def has_solana_keypair(text: str) -> bool:
    """A keypair is seed + public key. Deriving the second half tells it from a signature."""
    candidates: set[bytes | None] = set()
    for array in re.findall(r"\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*(?:,\s*)?\]", text):
        numbers = [int(n) for n in re.findall(r"\d+", array)]
        if max(numbers) < 256:
            candidates.add(bytes(numbers))
    candidates.update(bytes.fromhex(h) for h in re.findall(r"\b[0-9a-fA-F]{128}\b", text))
    candidates.update(
        base58_to_64_bytes(s) for s in re.findall(r"\b[1-9A-HJ-NP-Za-km-z]{64,88}\b", text)
    )
    return any(c is not None and ed25519_public_key(c[:32]) == c[32:] for c in candidates)


def load_word_indexes() -> dict[str, int]:
    words = Path(__file__).with_name("bip39_english.txt").read_text(encoding="utf-8").split()
    return {word: index for index, word in enumerate(words)}


def is_mnemonic(indexes: list[int]) -> bool:
    """Whether the BIP-39 checksum in the last word matches the rest."""
    value = 0
    for index in indexes:
        value = value << 11 | index
    checksum_bits = len(indexes) // 3
    entropy = (value >> checksum_bits).to_bytes(checksum_bits * 4, "big")
    expected = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)
    return value & ((1 << checksum_bits) - 1) == expected


def has_seed_phrase(text: str) -> bool:
    """Looks at letters only, so numbered lists, quotes, JSON and commas do not hide a phrase."""
    word_indexes = load_word_indexes()
    run: list[int] = []
    for word in re.findall(r"[a-z]+", text.lower()):
        index = word_indexes.get(word)
        if index is None:
            run = []
            continue
        run = [*run[-23:], index]
        if any(len(run) >= n and is_mnemonic(run[-n:]) for n in (12, 15, 18, 21, 24)):
            return True
    return False


def find_secrets(text: str) -> list[str]:
    found = [name for name, pattern in TOKENS if pattern.search(text)]
    if has_labelled_secret(text):
        found.append("labelled secret")
    if has_solana_keypair(text):
        found.append("Solana keypair")
    if has_seed_phrase(text):
        found.append("seed phrase")
    return found


def main() -> int:
    prompt: str = json.load(sys.stdin.buffer).get("prompt", "")
    found = [] if BYPASS in prompt else find_secrets(prompt)
    if not found:
        return 0
    reason = f"Blocked, not sent: {', '.join(found)}. False alarm? Add {BYPASS} to the prompt."
    # Without suppressOriginalPrompt the block message repeats the secret on screen.
    options = {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}
    print(json.dumps({"decision": "block", "reason": reason, "hookSpecificOutput": options}))
    print(reason, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
