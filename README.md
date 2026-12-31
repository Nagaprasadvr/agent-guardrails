# agent-guardrails

Safer global defaults for [Claude Code](https://code.claude.com): they make it harder for it to read your
secrets, run commands without you, or send your data somewhere.

This lowers the risk of accidents. **It is not a sandbox**; read [what it does not stop](#what-it-does-not-stop).

## Install

You need Python 3.9 or later and nothing else. It was written for macOS and has not been tested on Linux
or Windows. Read `install.py` and `rules/` first: they change settings for every project on your machine.

```sh
git clone https://github.com/Nagaprasadvr/agent-guardrails
cd agent-guardrails
python3 -m unittest discover hooks    # check the secret detector on your machine
python3 install.py
```

The installer merges with your settings, saves each file it changes as `<file>.bak-<time>`, and can be
run again safely.

**Then check that it works.** Restart Claude Code and:

1. Run `/permissions` and look for the rules.
2. Send this public test phrase, which should be blocked:
   `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`

## What it sets up

| File | What it adds | Enforced by |
|---|---|---|
| `~/.claude/settings.json` | Blocks file tools from reading [these paths](rules/settings.json): SSH, AWS, Azure, Google Cloud, Solana, GitHub, npm, PyPI, Cargo, Docker and Kubernetes credentials, `.env`, `*.pem`, `*.key` and similar | Claude Code |
| `~/.claude/settings.json` | Asks you before every shell command, edits to these rules, and Claude's own publishing tools | Claude Code |
| `~/.claude/hooks/block_secrets.py` | Stops a prompt containing a private key, token, Solana keypair or seed phrase before it is sent | Claude Code |
| `~/.claude/CLAUDE.md` | No shell commands or installs, no opening secrets or git-ignored files, no sending data out | Nothing: the model is only told |

## Make it yours

- **Let Claude run commands:** delete the first paragraph under `# Commands` in `~/.claude/CLAUDE.md`. You
  still approve each one, even commands you had allowed before. To stop that, remove `"Bash"` from
  `permissions.ask` in `~/.claude/settings.json`.
- **Block more files:** add `"Read(~/path/**)"` to `permissions.deny`.
- **Ask before using another MCP server:** add `"mcp__<server>"` to `permissions.ask`.
- **False alarm from the prompt check:** add `#not-secret` to the prompt.

## What it does not stop

- **Your conversation goes to the provider.** Anything Claude reads is sent to Anthropic.
- **Commands you approve.** They run as you. The deny rules cover common ones such as `cat`, but not a
  script or program that opens the file itself.
- **Other coding agents,** including ones started from a Claude Code plugin. They do not follow these rules.
- **Secrets in ordinary files,** such as `notes.txt` or shell history. Deny rules match paths, not contents.
- **Web requests and other MCP servers.** A fetched URL can carry data. Add `"WebFetch"` to
  `permissions.ask` to approve each one.
- **Some pasted secrets.** The prompt check misses unlabelled 32-byte hex keys (they look like hashes),
  short passwords and unusual formats. It checks what you type, not files, command output or images.
- **A broken prompt check.** If Python is missing or the hook crashes, prompts are sent unchecked. A
  blocked prompt can still be saved in local history. If you delete the hook file but leave its entry in
  `settings.json`, every prompt is blocked until you remove the entry.

Keep real wallet keys on a hardware wallet or another machine. For stronger isolation, run agents in a
container or VM that holds only the project.

**If you paste a secret and it is sent, treat it as leaked:** revoke the token, or move the funds to a new
wallet.

## Uninstall

1. In `~/.claude/settings.json`, remove the entries listed in `rules/settings.json`. Your oldest
   `settings.json.bak-<time>` shows which ones you already had; keep those.
2. In `~/.claude/CLAUDE.md`, remove the text between the two `agent-guardrails` markers.
3. Delete `block_secrets.py` and `bip39_english.txt` from `~/.claude/hooks`.

Earlier versions also set up Codex. To undo that, remove the text between the markers in
`~/.codex/AGENTS.md`, the `permissions.no-secrets` tables, `default_permissions` and `web_search` from
`~/.codex/config.toml`, and `"Edit(~/.codex/**)"` from `permissions.ask` in `~/.claude/settings.json`.

You can also restore the `.bak-<time>` files, but that drops any later changes. Backups can contain tokens
from your settings, so delete them once you are happy.

## License

[MIT](LICENSE)
