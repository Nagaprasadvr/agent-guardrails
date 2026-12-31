"""Adds secret-protection rules to Claude Code.

Merges with existing settings and is safe to run again. Everything is prepared first, so an
invalid settings file stops the install before any file is written.
"""

from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent
CLAUDE = Path.home() / ".claude"
MARKER = "<!-- agent-guardrails -->"
END_MARKER = "<!-- /agent-guardrails -->"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def merge_settings(path: Path) -> str:
    text = read(path)
    try:
        settings: dict[str, Any] = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        # No details: the parser's message could quote a token from the file.
        sys.exit(f"error: {path} is not valid JSON; nothing was changed")
    before = json.dumps(settings)
    rules: dict[str, Any] = json.loads(read(REPO / "rules/settings.json"))

    permissions = settings.setdefault("permissions", {})
    for kind, entries in rules["permissions"].items():
        current = permissions.setdefault(kind, [])
        current.extend(entry for entry in entries if entry not in current)
    prompt_hooks = settings.setdefault("hooks", {}).setdefault("UserPromptSubmit", [])
    prompt_hooks.extend(
        hook for hook in rules["hooks"]["UserPromptSubmit"] if hook not in prompt_hooks
    )
    if json.dumps(settings) == before:
        return text
    return json.dumps(settings, indent=2, ensure_ascii=False) + "\n"


def append_rules(path: Path, rules: Path) -> str:
    text = read(path)
    if MARKER in text:
        return text
    start = f"{text.rstrip()}\n\n" if text.strip() else ""
    return f"{start}{MARKER}\n{read(rules)}{END_MARKER}\n"


def write(path: Path, text: str, stamp: str) -> None:
    if path.exists():
        if read(path) == text:
            print(f"kept:    {path}")
            return
        backup = path.with_name(f"{path.name}.bak-{stamp}")
        shutil.copy2(path, backup)
        backup.chmod(0o600)
        print(f"backup:  {backup}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(f"updated: {path}")


def main() -> None:
    # Settings come last, so the hook exists before it is registered.
    planned: dict[Path, str] = {
        CLAUDE / "hooks" / name: read(REPO / "hooks" / name)
        for name in ("bip39_english.txt", "block_secrets.py")
    }
    planned[CLAUDE / "CLAUDE.md"] = append_rules(CLAUDE / "CLAUDE.md", REPO / "rules/CLAUDE.md")
    planned[CLAUDE / "settings.json"] = merge_settings(CLAUDE / "settings.json")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    for path, text in planned.items():
        write(path, text, stamp)

    print("\nDone. Restart Claude Code, then run /permissions to check the rules.")


if __name__ == "__main__":
    main()
