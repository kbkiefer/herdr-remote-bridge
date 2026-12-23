"""Settings, read once at start from ~/.local/share/herdr-remote-bridge/config.json and the environment.

Write tools stay off unless the config says "enable_write": true. Even then each write needs the herdr.write scope
(the owner chose "Allow read + write" when the app signed in). The bridge only marks the write
tools as risky (destructive); the chat app decides whether to ask in the chat. The Allow box on this Mac follows
"write_approval".
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

HOME = Path.home()
STATE_DIR = Path(os.environ.get('HERDR_BRIDGE_STATE', HOME/'.local/share/herdr-remote-bridge'))
DEFAULT_PORT = 7431
APPROVAL_MODES = ('every', 'risky')


@dataclass(frozen=True)
class Config:
    # The address the chat app uses, set by the owner (for example https://herdr.example.com, through their own
    # tunnel). No default: without it the bridge is reachable on this Mac only, at http://127.0.0.1:<port>.
    public_url: str = ''
    host: str = '127.0.0.1'                        # never 0.0.0.0: only the owner's tunnel reaches it
    port: int = DEFAULT_PORT
    socket: Path = HOME/'.local/state/herdr-core/default/default.sock'
    state_dir: Path = STATE_DIR
    log_files: dict = field(default_factory=lambda: {
        'core': str(HOME/'.local/state/herdr-core/default/core.log'),
        'holder': str(HOME/'.local/state/herdr-core/default/holder.log'),
    })
    enable_write: bool = False
    approve_timeout: int = 120                     # seconds the sign-in box waits before it says no
    # "every" (default): an Allow/Deny box on this Mac before every write (typing, opening, closing).
    # "risky": a box only for risky typing and for closing what this app did not open or what is busy.
    write_approval: str = 'every'
    # Folders open_terminal may start in, by name: {"my-site": "~/Code/my-site"}. Empty means none.
    projects: dict = field(default_factory=dict)
    # Terminal name, title or "where" label patterns (shell style, like "prod-*") that the bridge's tools may never
    # type into or close.
    protected_terminals: tuple = ()
    hc: str = 'hc'
    write_approve_timeout: int = 300               # seconds the write box waits; silence means no
    write_inline_wait: int = 40                    # seconds a write tool waits before answering "still waiting"

    @property
    def url(self) -> str:
        """The address the bridge answers as: the public address, or this Mac only when none is set."""
        return self.public_url or f'http://127.0.0.1:{self.port}'

    @property
    def resource(self) -> str:
        return self.url+'/mcp'

    @property
    def write_allowed(self) -> bool:
        return self.enable_write is True


def load(path: Path | None = None) -> Config:
    path = path or STATE_DIR/'config.json'
    data = json.loads(path.read_text()) if path.exists() else {}
    known = {k: v for k, v in data.items() if k in Config.__dataclass_fields__}
    for key in ('socket', 'state_dir'):
        if key in known:
            known[key] = Path(known[key]).expanduser()
    if 'log_files' in known:
        logs = known['log_files']
        if not isinstance(logs, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in logs.items()):
            raise SystemExit('log_files must map names to files, like {"core": "~/.local/state/herdr-core/default/core.log"}')
        known['log_files'] = {k: str(Path(v).expanduser()) for k, v in logs.items()}
    if 'hc' in known and '/' in str(known['hc']):
        known['hc'] = str(Path(known['hc']).expanduser())
    if known.get('public_url'):
        known['public_url'] = str(known['public_url']).rstrip('/')
        if not known['public_url'].startswith(('https://', 'http://127.0.0.1', 'http://localhost')):
            raise SystemExit('public_url must start with https:// (or be left empty for this Mac only)')
    else:
        known['public_url'] = ''
    if known.get('host', '127.0.0.1') not in ('127.0.0.1', 'localhost', '::1'):
        raise SystemExit('herdr-remote-bridge listens on this Mac only; host must be 127.0.0.1')
    if known.get('write_approval', 'every') not in APPROVAL_MODES:
        raise SystemExit('write_approval must be "every" or "risky"')
    projects = known.get('projects') or {}
    if not isinstance(projects, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in projects.items()):
        raise SystemExit('projects must map names to folders, like {"my-site": "~/Code/my-site"}')
    known['projects'] = {k: str(Path(v).expanduser()) for k, v in projects.items()}
    if 'never_close' in data:
        raise SystemExit('never_close was renamed: use "protected_terminals" in config.json')
    patterns = known.get('protected_terminals') or []
    if not isinstance(patterns, list) or not all(isinstance(p, str) and p for p in patterns):
        raise SystemExit('protected_terminals must be a list of name patterns, like ["prod-*"]')
    known['protected_terminals'] = tuple(patterns)
    return Config(**known)
