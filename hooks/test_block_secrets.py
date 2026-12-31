"""Run with `python3 -m unittest discover hooks`. All secrets here are public test vectors or fakes."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

import block_secrets

HOOK = Path(block_secrets.__file__)
KINDS = {name for name, _ in block_secrets.TOKENS} | {"labelled secret", "Solana keypair", "seed phrase"}

# RFC 8032 section 7.1, tests 1 and 2: seed, then public key.
RFC8032 = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    ),
]
KEYPAIR = bytes.fromhex("".join(RFC8032[0]))
SIGNATURE = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)
WORDS = ["abandon"] * 11 + ["about"]
ADDRESS = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"


def base58(data: bytes) -> str:
    value, text = int.from_bytes(data, "big"), ""
    while value:
        value, digit = divmod(value, 58)
        text = block_secrets.BASE58[digit] + text
    return text


BLOCKED: dict[str, str] = {
    "PEM private key": "-----BEGIN PRIVATE KEY-----\n" + "MC4CAQAwBQYDK2Vw" * 3,
    "GitHub token": "clone with ghp_" + "a1B2" * 9,
    "labelled value": "API_KEY=" + "x9y8z7" * 5,
    "publish token": "PUBLISH_TOKEN=" + "x9y8z7" * 5,
    "keypair as JSON": json.dumps(list(KEYPAIR)),
    "keypair as base58": "my key " + base58(KEYPAIR),
    "keypair as hex": KEYPAIR.hex(),
    "seed phrase": " ".join(WORDS),
    "numbered seed phrase": "\n".join(f"{i}. {w}" for i, w in enumerate(WORDS, 1)),
    "seed phrase in an env file": f'MNEMONIC="{" ".join(WORDS)}"',
    "seed phrase as JSON": json.dumps(WORDS),
}
ALLOWED: dict[str, str] = {
    "request": "can you check this function because that might break after merge since nobody updated",
    "signature": "check transaction " + base58(SIGNATURE),
    "address": f"Public Key: {ADDRESS}\ntoken: {ADDRESS}",
    "code": "const key = ed25519.utils.randomPrivateKey(); let seed = sha3_256.hash_bytes_fixed(x);",
    "words with a wrong checksum": " ".join(["abandon"] * 12),
    "PEM parser":'const HEADER = "-----BEGIN PRIVATE KEY-----";',
    "bypass": " ".join(WORDS) + " #not-secret",
}


def run_hook(prompt: str) -> subprocess.CompletedProcess[str]:
    payload = json.dumps({"prompt": prompt})
    return subprocess.run([sys.executable, str(HOOK)], input=payload, capture_output=True, text=True)


class BlockSecretsTest(unittest.TestCase):
    def test_blocks_secrets_without_repeating_them(self) -> None:
        for name, prompt in BLOCKED.items():
            with self.subTest(name):
                result = run_hook(prompt)
                self.assertEqual(result.returncode, 2, result.stderr)
                output = json.loads(result.stdout)
                self.assertEqual(output["decision"], "block")
                self.assertTrue(output["hookSpecificOutput"]["suppressOriginalPrompt"])
                # The only variable part of the message is a list of known kinds.
                kinds = output["reason"].split(": ", 1)[1].split(". False alarm?")[0].split(", ")
                self.assertLessEqual(set(kinds), KINDS)
                self.assertEqual(result.stderr.strip(), output["reason"])

    def test_allows_ordinary_prompts(self) -> None:
        for name, prompt in ALLOWED.items():
            with self.subTest(name):
                result = run_hook(prompt)
                self.assertEqual((result.returncode, result.stdout), (0, ""), result.stderr)

    def test_ed25519_matches_rfc8032(self) -> None:
        for seed, public in RFC8032:
            derived = block_secrets.ed25519_public_key(bytes.fromhex(seed))
            self.assertEqual(derived.hex(), public)

    # The hash of the official english.txt, so a changed or missing word is caught.
    def test_word_list_is_the_official_one(self) -> None:
        words = HOOK.with_name("bip39_english.txt").read_text(encoding="utf-8").split()
        digest = hashlib.sha256(("\n".join(words) + "\n").encode()).hexdigest()
        self.assertEqual(digest, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")


if __name__ == "__main__":
    unittest.main()
