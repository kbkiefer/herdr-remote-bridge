# Remote Bridge for Herdr (unofficial)

A small server that lets Claude (or another app that speaks MCP, the Model Context Protocol) see and, if you
allow it, steer the terminals and coding agents that the Herdr app runs on your Mac. You can then ask Claude on
your phone or in a browser things like "which of my agents is waiting on me?" or "answer 2 in that terminal".

This is an independent project. It is not made, endorsed or supported by Herdr or by Anthropic. The name
"Herdr" belongs to its owners; this project only works with it. The code calls itself `herdr-remote-bridge`.

> **Read this first.**
>
> - **Reading sends your screens away.** Read access sends what is on your terminals to the connected chat
>   service (for example Claude's servers). Secret removal is best effort and will miss some secrets.
> - **One approved line can do anything you can.** Anyone who can write through this bridge can run commands on
>   your Mac: typing into a shell is running a command. If you approve even one line typed into a plain terminal
>   (a shell, python, ssh), that line can do anything you can do on the Mac. That includes switching the Allow
>   box off, changing these settings, or closing your terminals some other way. `protected_terminals` only stops
>   the bridge's own tools; it cannot stop a command you approved.
> - Write access is off until you turn it on, and then every write waits for your Allow in a box on the Mac.
>   Only connect apps and accounts you trust, and keep your tunnel address private.

## What it does

Reading (always on, after sign-in):

- `herdr_status`: Herdr's health, how many terminals are live, other machines Herdr connects to.
- `list_layout` and `list_agents`: your spaces, tabs and panes, and which agents are working, blocked or done.
- `read_pane`: the last lines of one terminal.
- `recent_logs`: the last lines of Herdr's own logs.
- `wait_for_terminal`: wait up to 45 seconds for a terminal to show some text or reach a state.

Text that looks like a secret (API keys, tokens, passwords, one-time codes, long random strings) is removed
before anything leaves your Mac. This is best effort: it errs on the side of hiding, so some harmless ids are
hidden too, but it cannot catch every secret. Everything else on your screens goes to the chat service.

Writing (off until you turn it on):

- `type_in_pane`: type one line (up to 400 characters, then Enter) or a few named keys into a terminal.
- `open_terminal`: open a shell, `claude` or `codex` terminal in one of the project folders you listed. No other
  command and no flags can be given.
- `close_terminal`: end a terminal's program and remove it.
- `write_request_status`: see how a write ended.

Every write is limited to 20 an hour, at most 2 boxes can wait at a time, nothing is retried, and each request and
its outcome is written to `writes.log` in the state folder.

## What it needs

- A Mac with Apple silicon (M1 or newer) that you leave on. Intel Macs are not supported: one of the pinned
  packages has no ready-made Intel version. `install.sh` checks this.
- The newer Herdr app, the one that includes `herdr-core` and the `hc` command. The older terminal-only version of
  Herdr does not work with this bridge. Check with: `hc --help`.
- Python 3.12, 3.13 or 3.14 (`python3 --version`; `brew install python@3.14` if needed). `install.sh` checks
  this too.
- For use from outside your Mac: a tunnel that gives the bridge an `https://` address (see below).

## Setup

```sh
git clone https://github.com/kbkiefer/herdr-remote-bridge.git
cd herdr-remote-bridge
./install.sh
```

`install.sh` checks macOS, the chip, Python and `hc`, makes its own Python environment in
`~/.local/share/herdr-remote-bridge` (the exact package versions in `requirements.lock`, each checked against
its hash), copies the code there, writes a first `config.json` and asks whether to run
the bridge in the background (now and at every login). It never changes Herdr.

The first config is read-only and answers on this Mac only, at `http://127.0.0.1:7431`. Check it with:

```sh
curl http://127.0.0.1:7431/health
```

### Settings (`~/.local/share/herdr-remote-bridge/config.json`)

See `config.example.json`. After a change, run `./install.sh --service` again to restart the background service.
Paths in `projects`, `socket`, `log_files` and `hc` may start with `~`.

**Another state folder.** You can set `HERDR_BRIDGE_STATE` before running `install.sh` to use another folder
instead of `~/.local/share/herdr-remote-bridge`. The background service then uses it by itself. Everything else in
this README is written for the default folder: if you use another one, set `HERDR_BRIDGE_STATE` in the same
terminal before each command (`pair`, `clients`, `allow-box`, `revoke-all`, `./uninstall.sh`) and put your folder
in place of `~/.local/share/herdr-remote-bridge` in the paths. The double-click `.command` files cannot see a
setting made in a terminal, so they always use the default folder.

| Setting | Default | Meaning |
|---|---|---|
| `public_url` | empty | Your tunnel's `https://` address. Empty means this Mac only. |
| `port` | 7431 | The local port. The bridge only ever listens on 127.0.0.1. |
| `hc` | found by install.sh | Path to Herdr's `hc` command. |
| `enable_write` | false | Turns the write tools on. This one setting is enough; nothing else needs setting. |
| `write_approval` | `"every"` | `"every"`: a box before every write. `"risky"`: see below. |
| `projects` | `{}` | Folders `open_terminal` may use, by name: `{"my-site": "~/Code/my-site"}`. |
| `protected_terminals` | `[]` | Name patterns of terminals the bridge may never type into or close, like `["prod-*"]`. |
| `socket` | `~/.local/state/herdr-core/default/default.sock` | Where Herdr's core listens. Change it only if Herdr uses another place. |
| `log_files` | Herdr's `core.log` and `holder.log` next to the socket | The logs `recent_logs` may read, by name. |

Herdr's own `XDG_STATE_HOME`, `HC_SESSION` and `HC_SOCKET` settings are **not** read by the bridge. If you set any
of them so Herdr keeps its socket somewhere else, put the real paths in `socket` and `log_files`.

## Giving it a web address

Claude's custom connectors run in the cloud, so they need an `https://` address that reaches your Mac. Make one
with a tunnel you control, pointed at `http://127.0.0.1:7431`. Two common choices:

- **Cloudflare Tunnel** (`cloudflared`): needs a domain on Cloudflare. You get something like
  `https://herdr.example.com`.
- **Tailscale Funnel**: needs a Tailscale account. You get something like `https://my-mac.example.ts.net`.

Follow that service's own guide to set it up. Then put the address in `config.json`:

```json
"public_url": "https://herdr.example.com"
```

and run `./install.sh --service` again. Changing `public_url` later signs every app out: each sign-in is tied to the
address it was made for, so apps must pair again. The bridge never listens on anything but 127.0.0.1; the tunnel is the only
way in from outside.

## Connecting it to Claude

1. In Claude, open Settings, then Connectors, and add a custom connector.
2. Give it a name and the address `https://herdr.example.com/mcp` (your `public_url` plus `/mcp`).
3. Before you press Connect, turn pairing on (below).

## Pairing a new app

New apps can only sign up while pairing is on, for 10 minutes at a time:

```sh
cd ~/.local/share/herdr-remote-bridge/app && ~/.local/share/herdr-remote-bridge/venv/bin/python -m herdr_remote_bridge pair
```

or double-click `Pair a new app.command` in this folder. If you downloaded this folder as a zip, macOS may refuse
to open `.command` files ("cannot be opened because it is from an unidentified developer"). Use the command above
instead, or right-click the file, choose Open, then Open again. Then press Connect in Claude. A sign-in page shows a
6-digit code, and a box opens on your Mac naming the app in quotes (the app picks its own name, so check it). Type
the code into the box and choose:

- **Allow read-only**: the app can only read.
- **Allow read + write**: only offered when write tools are on.
- **Deny** (the default), a wrong code or no answer means no.

Existing connections never need pairing again. Turn pairing off early with `pair-off`.

## Turning on write access

1. Set `"enable_write": true` in `config.json`. Nothing else needs setting.
2. Run `./install.sh --service` to restart the bridge with it.
3. Turn pairing on, remove the connector in Claude and add it again, then choose **Allow read + write** in the box.

Turning write access off later removes write permission from every existing connection for good (at the next
start of the bridge). To write again after that, turn it on and pair again.

### What asks for Allow

With `"write_approval": "every"` (the default), a box opens on your Mac before **every** write: typing, opening and
closing. It names the app, the terminal, what runs there and exactly what would be typed. Deny is the default
button; no answer within 5 minutes means no. After Allow, the terminal is read again: if it changed (a question
went away, a shell took over), nothing is sent.

With `"write_approval": "risky"`, these go **without a box**:

- **Opening a new terminal** (a shell, `claude` or `codex`) in one of your `projects` folders. A new shell
  terminal is then open for the app to use, and typing into a shell always asks (below).
- **Typing** into a terminal whose program in front is a known coding agent (Claude Code, Codex, Gemini and
  similar; the list is `KNOWN_AGENTS` in `writes.py`), unless one of the cases below applies.
- **Closing** a terminal that this app opened itself and that is not busy.

These **still ask**:

- Typing when no coding agent reports its status there, or when the program in front is a shell, python, node,
  psql, ssh, sudo, an editor, anything unknown or anything the bridge cannot read.
- Typing when the agent is waiting on a question, keys that include `ctrl+c`, and text starting with `!`,
  `/exit`, `/quit`, `/logout`, `/permissions` or `/approvals`.
- Closing a terminal this app did not open (or any terminal after the bridge restarts), or one that is busy.

The bridge only marks its write tools as risky; the chat app decides whether to ask you in the chat, and it may not. **Warning:** in this mode, a wrong or tricked request that does not look risky goes straight to your
terminal. Only choose it if you accept that.

Whatever the mode, closing a terminal that this app did not open, or one that is busy, always shows the box.
Herdr's own terminals, the bridge's own terminal and anything matching `protected_terminals` can never be closed,
and terminals matching `protected_terminals` can never be typed into. This only limits the bridge's tools (see
the warning at the top).

### Turning the box off for one app

```sh
cd ~/.local/share/herdr-remote-bridge/app && ~/.local/share/herdr-remote-bridge/venv/bin/python -m herdr_remote_bridge clients
cd ~/.local/share/herdr-remote-bridge/app && ~/.local/share/herdr-remote-bridge/venv/bin/python -m herdr_remote_bridge allow-box off <client id>
```

After this, that one app's writes go without the box (closing what it did not open, or anything busy, still
asks). Nothing on your Mac then stops a wrong or tricked request from that app. To bring the box back for every
app, double-click `Turn the Allow box on.command` or run `allow-box on`. `allow-box status` shows who has it off.

## Turning things off

- Sign every app out at once and bring the Allow box back for every app:
  `cd ~/.local/share/herdr-remote-bridge/app && ~/.local/share/herdr-remote-bridge/venv/bin/python -m herdr_remote_bridge revoke-all`
- Read-only again: set `"enable_write": false` and run `./install.sh --service`. Existing connections lose write
  permission for good.
- Stop the background service until the next login:
  `launchctl bootout gui/$(id -u)/com.herdr-remote-bridge.server`. It starts again when you log in, because its
  file in `~/Library/LaunchAgents` is still there.
- Stop it for good: run `./uninstall.sh` (it asks before deleting your settings and sign-ins), or run the
  `launchctl bootout` line above and then delete
  `~/Library/LaunchAgents/com.herdr-remote-bridge.server.plist`. `./install.sh --service` turns it on again.
- Stop your tunnel in its own app or service.

## Removing it

```sh
./uninstall.sh
```

It stops and removes the background service and asks before deleting `~/.local/share/herdr-remote-bridge`
(sign-ins, logs, config). It never touches Herdr. Also remove the connector in Claude and stop your tunnel.
`install.sh` installs without pip's download cache. If you ran the Development commands below, pip may have
left a cache in `~/Library/Caches/pip`; `python3 -m pip cache purge` removes it.

## Limits and known issues

- **macOS permission box after a restart.** macOS may show a box asking whether Python may access your Documents
  folder (or another protected folder), for example when a terminal you read or open lives there. Until you answer
  it, the bridge can hang. Answer it on the Mac; you can review this later in System Settings, Privacy & Security.
- The Allow boxes appear on the Mac's screen. If nobody is at the Mac, writes time out and nothing happens.
- Closing works on this Mac only; terminals on other machines Herdr connects to can be read but not closed.
- The list of terminals an app opened is kept in memory, so after a restart every close asks.
- Secret removal is best effort and pattern-based; it cannot catch everything. Do not keep secrets on screen.
- Error messages sent to apps leave out local paths and your user name; the full detail is in
  `~/.local/share/herdr-remote-bridge/logs/server.err.log`.
- Tested with the MCP Python SDK version pinned in `requirements.lock`.

## Development

```sh
python3.14 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.lock && .venv/bin/pip install pytest
.venv/bin/python -m pytest -q
```

The tests use a fake Herdr socket and invented data; they never touch a real Herdr.

## License

MIT, see `LICENSE`. Copyright (c) 2026 Kiefer Studio.
