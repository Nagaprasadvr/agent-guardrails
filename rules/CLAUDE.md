# Commands

Never run any shell command, in any repo. This includes scripts, one-off commands, git, gh, builds,
type checks and tests. Hand over the exact command and wait for the user to run it and share the
output. Reading and editing files with the file tools is fine. Sub-agents follow the same rule.

Never install any software or packages. Hand over the exact install command instead.

# Secrets and data

Never open, copy, print or move secrets: `.env` files, private keys, wallet keypairs, seed phrases,
tokens, credentials. If a task needs one, ask first.
Treat every git-ignored file as a secret: read `.gitignore` first, and never open, search, copy or send
an ignored file, or pass it to a sub-agent or another tool, without asking. Only build output and
installed dependencies (`target`, `node_modules`, `dist`) are exempt.
Never send code or data to any outside service, or publish it, without asking.
