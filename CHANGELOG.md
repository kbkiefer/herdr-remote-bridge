# Changelog

## 0.1.0 (2026-12-22)

First public version of Remote Bridge for Herdr (unofficial). Read Herdr terminals and agents from Claude or
another MCP app, with best-effort secret removal; sign-in with pairing, a six-digit code and an Allow box on the
Mac that shows the app's cleaned-up name in quotes; sign-ins tied to the public address; optional write tools
(typing, opening and closing terminals) with an Allow box before every write by default, a "risky only" setting
that skips the box only for known coding agents, `protected_terminals` that refuse typing and closing, an hourly
limit, a log and a recheck after Allow; turning writes off drops write permission from existing sign-ins for
good; per-app Allow box switch, cleared by `revoke-all`; error text without local paths; hashed
`requirements.lock` (Apple silicon, Python 3.12 to 3.14); `install.sh` and `uninstall.sh`.
