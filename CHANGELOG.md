# Changelog

## First public release (2026-12-24)

- The license and README credit Kiefer Studio, and the setup steps give this repository's address.
- Seed phrases are hidden on the lines below their label too, without hiding ordinary lines there.

## Fixes after 0.1.0 (2026-12-22)

- `"enable_write": true` in `config.json` is now enough to turn the write tools on. The second switch (an
  environment variable that `install.sh` copied from the config) added no safety and could leave writes off
  without saying why.
- `log_files` paths may start with `~`, like the other paths (a test now covers `socket` too).
- The sign-in box on the Mac now says plainly that read + write lets an app type into terminals and open and
  close them.
- README: how to stop the background service for good (not only until the next login), exactly what goes without a
  box in "risky" mode (opening a terminal included) and what still asks, and which folder the helper commands use
  when `HERDR_BRIDGE_STATE` points somewhere else.

## 0.1.0 (2026-12-22)

First version of Remote Bridge for Herdr (unofficial). Read Herdr terminals and agents from Claude or
another MCP app, with best-effort secret removal; sign-in with pairing, a six-digit code and an Allow box on the
Mac that shows the app's cleaned-up name in quotes; sign-ins tied to the public address; optional write tools
(typing, opening and closing terminals) with an Allow box before every write by default, a "risky only" setting
that skips the box only for known coding agents, `protected_terminals` that refuse typing and closing, an hourly
limit, a log and a recheck after Allow; turning writes off drops write permission from existing sign-ins for
good; per-app Allow box switch, cleared by `revoke-all`; error text without local paths; hashed
`requirements.lock` (Apple silicon, Python 3.12 to 3.14); `install.sh` and `uninstall.sh`.
