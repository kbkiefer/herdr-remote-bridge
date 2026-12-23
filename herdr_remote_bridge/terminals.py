"""open_terminal, wait_for_terminal and close_terminal: terminals on this Mac, opened and closed through Herdr. WRITE
(wait is read-only).

  open_terminal(kind, project, label) - `hc run --bg` in a folder named in the config's "projects" map. kind is
        shell (this Mac's own shell), claude or codex, started with no flags: the agents keep their normal
        permission prompts. No free command. Shows the Allow box in "every" mode (the default); counted in the
        hourly limit and logged.
  wait_for_terminal(pane, text or state, up to 45 s) - reads only (terminal.get / terminal.read over the read-only
        socket). The text is looked for in the redacted screen, so it cannot be used to guess a secret.
  close_terminal(pane) - `hc kill` (a live one) then `hc rm`. Closing a terminal this app did not open (same
        client, same name and start time and pid, so a reused address never matches), or one that is busy, always
        opens the Allow box naming what runs there, EVEN for an app listed in allow-box-off.json. After Allow the
        terminal is read again: another terminal on that address or a new protection means nothing is closed.
        Refused before any box: other machines, the bridge's own terminal, Herdr's own and any terminal whose
        name, title or "where" label matches the config's "protected_terminals" patterns (typing is refused there too).
The list of terminals this app opened lives in memory: after a bridge restart every close asks the owner.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path

from .hc import ADDRESS
from .redact import redact
from .writes import SHELLS, WriteRefused, caller_label, protected_match, UNKNOWN_CALLER

KINDS = {'shell': [], 'claude': ['claude'], 'codex': ['codex']}
AGENT_PROGRAMS = {'claude', 'codex'}
LABEL_MAX = 60
WAIT_MAX = 45
WAIT_TEXT_MAX = 200
WAIT_STATES = ('idle', 'done', 'working', 'blocked', 'finished', 'not_working')
IDLE_STATES = ('idle', 'done')
OPENED_BY = 'herdr-remote-bridge'
BOX_TITLE = 'Remote Bridge for Herdr: closing a terminal'
OPEN_TITLE = 'Remote Bridge for Herdr: opening a terminal'
CONTROL = re.compile('[\x00-\x1f\x7f-\x9f  ]')
HERDR_PROGRAMS = {'hc', 'herdr', 'herdr-core', 'herdr-app', 'herdr.app'}


def _clean(text, n=120) -> str:
    return ' '.join(CONTROL.sub(' ', redact(str(text or ''))).split())[:n]


def _program(info: dict) -> str:
    argv = (info.get('foreground') or {}).get('argv') or info.get('argv') or []
    return Path(str(argv[0])).name.lstrip('-').lower() if argv else ''


def _identity(info: dict) -> tuple:
    """What makes a terminal this one and not a later one on the same address."""
    return (info.get('name'), info.get('created_ms'), info.get('pid'))


def _runs(info: dict) -> str:
    status = info.get('status') or {}
    argv = (info.get('foreground') or {}).get('argv') or info.get('argv') or []
    what = ' '.join(str(a) for a in argv) or 'no program shown'
    return _clean(f"{status['app']} ({what})" if status.get('app') else what)


def child_pids(pid) -> list[int] | None:
    """Processes whose parent is pid (a shell's background jobs and servers), or None when they cannot be read."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return None
    try:
        out = subprocess.run(['/bin/ps', '-A', '-o', 'pid=,ppid='], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    rows = [line.split() for line in out.stdout.splitlines()]
    rows = [r for r in rows if len(r) == 2 and r[0].isdigit() and r[1].isdigit()]
    if out.returncode != 0 or not rows:
        return None
    return [int(p) for p, parent in rows if int(parent) == pid]


class Terminals:
    def __init__(self, desk, *, clock=time.time, sleep=time.sleep, own_terminal: str | None = None,
                 children=child_pids, protected_terminals=()):
        self.desk, self.clock, self.sleep, self.children = desk, clock, sleep, children
        self.protected_terminals = tuple(str(p).lower() for p in protected_terminals or ())
        self.own_terminal = own_terminal if own_terminal is not None else os.environ.get('HC_TERMINAL_ID', '')
        self.opened: dict[str, dict] = {}     # address -> {client, name, created_ms, pid, kind}
        self.lock = threading.Lock()

    # ------------------------------------------------------------ open
    def open(self, core, kind: str, project: str, label: str = '', caller=None) -> dict:
        if kind not in KINDS:
            raise WriteRefused(f"kind must be one of {', '.join(KINDS)}")
        if CONTROL.search(str(label or '')) or CONTROL.search(str(project or '')):
            raise WriteRefused('project and label cannot hold control characters')
        project, label = str(project or '').strip(), ' '.join(str(label or '').split())
        if len(label) > LABEL_MAX:
            raise WriteRefused(f'label can be at most {LABEL_MAX} characters')
        paths = self.desk.project_paths() if callable(self.desk.project_paths) else (self.desk.project_paths or {})
        folder = str((paths or {}).get(project) or '').strip()
        if not folder.startswith('/') or '..' in Path(folder).parts or '\x00' in folder:
            local = sorted(k for k, v in (paths or {}).items()
                           if isinstance(v, str) and v.startswith('/') and '..' not in Path(v).parts)
            raise WriteRefused(f'unknown project {project!r} (add it to "projects" in config.json)'
                               + (f"; known: {', '.join(local)}" if local else ''))
        name = f'hrb-{kind}-{secrets.token_hex(3)}'
        where = f'{project} / {label}' if label else f'{project} / {kind}'
        argv = [self.desk.hc, 'run', '--bg', '--json', '--no-parent', '--no-notify', '--name', name, '--cwd', folder,
                '--label', f'where={where}', '--label', f'herdr.project={project}',
                '--label', f'herdr.opened_by={OPENED_BY}']
        if KINDS[kind]:
            argv += ['--', *KINDS[kind]]
        client = (caller or UNKNOWN_CALLER)[1]
        card = (f'{caller_label(caller)} wants to open a terminal on this Mac.\n'
                f'Kind: {kind}\nProject: {project} ({folder})\nLabel: {label or "(none)"}')

        def act():
            out = self.desk._ok(self.desk.run(argv))
            address = None
            for line in reversed(out.strip().splitlines()):   # stderr may follow the JSON line
                try:
                    address = json.loads(line).get('address')
                    break
                except (ValueError, AttributeError):
                    continue
            if address and ADDRESS.match(str(address)):
                try:
                    info = core.call('terminal.get', {'terminal': address}) or {}
                except Exception:
                    info = {}
                if info.get('name') == name and info.get('created_ms'):
                    with self.lock:
                        self.opened[address] = {'client': client, 'name': name, 'created_ms': info.get('created_ms'),
                                                'pid': info.get('pid'), 'kind': kind}
            return out
        return self.desk._submit('open', card, act, caller=caller, title=OPEN_TITLE)

    # ------------------------------------------------------------ wait (read-only)
    def wait(self, core, pane: str, text: str = '', state: str = '', timeout: int = WAIT_MAX) -> dict:
        if not ADDRESS.match(pane or ''):
            raise WriteRefused('pane must be an address like t2w or other-mac/t11')
        text, state = str(text or ''), str(state or '').lower()
        if bool(text) == bool(state):
            raise WriteRefused(f"give either text or state ({', '.join(WAIT_STATES)}), not both")
        if text and (len(text) > WAIT_TEXT_MAX or CONTROL.search(text)):
            raise WriteRefused(f'text must be one line, at most {WAIT_TEXT_MAX} characters')
        if state and state not in WAIT_STATES:
            raise WriteRefused(f"state must be one of {', '.join(WAIT_STATES)}")
        timeout = max(1, min(int(timeout or WAIT_MAX), WAIT_MAX))
        start = self.clock()
        while True:
            info = core.call('terminal.get', {'terminal': pane}) or {}
            now = 'finished' if info.get('state') != 'live' else ((info.get('status') or {}).get('state') or 'no status')
            screen = redact(((core.call('terminal.read', {'terminal': pane, 'lines': 80}) or {}).get('text') or '')
                            .rstrip('\n'))
            if state:
                matched = now == state or (state == 'not_working' and now != 'working')
            else:
                matched = text in screen
            waited = self.clock() - start
            if matched or waited >= timeout or now == 'finished':
                return {'pane': pane, 'matched': matched, 'waited_seconds': round(waited, 1), 'state': now,
                        'last_lines': '\n'.join(screen.split('\n')[-20:])[-3000:]}
            self.sleep(1)

    # ------------------------------------------------------------ close
    def protected(self, core, info: dict, pane: str) -> str | None:
        """Why this terminal may never be closed through the connector, or None."""
        name, title = str(info.get('name') or '').lower(), str(info.get('title') or '').lower()
        everything = ' '.join(str(a) for a in ((info.get('foreground') or {}).get('argv') or [])
                              + list(info.get('argv') or [])).lower()
        if self.own_terminal and pane == self.own_terminal or 'herdr_remote_bridge' in everything \
                or 'herdr-remote-bridge' in everything:
            return "it is this bridge's own terminal"
        programs = {_program(info), _program({'argv': info.get('argv')})}
        if programs & HERDR_PROGRAMS or name.startswith('herdr'):
            return "it is Herdr's own"
        return protected_match(info, self.protected_terminals)

    def mine(self, info: dict, pane: str, caller) -> bool:
        with self.lock:
            entry = self.opened.get(pane)
        return bool(entry and entry['client'] == (caller or UNKNOWN_CALLER)[1] and entry['client'] != 'none'
                    and (info.get('labels') or {}).get('herdr.opened_by') == OPENED_BY
                    and _identity(info) == (entry['name'], entry['created_ms'], entry['pid']))

    def busy(self, info: dict) -> str | None:
        """Why a terminal is not idle, or None. Finished terminals are idle. A shell with child processes (a
        background job, a server) is busy, and so is a shell whose children cannot be read."""
        if info.get('state') != 'live':
            return None
        status, program = info.get('status') or {}, _program(info)
        if status.get('app'):
            if status.get('state') not in IDLE_STATES:
                return f"the agent is {status.get('state') or 'in an unknown state'}"
            if program and program not in AGENT_PROGRAMS and program not in SHELLS and program != str(status['app']):
                return f'{program} is running in it'
            return None
        if program in SHELLS:
            kids = self.children(info.get('pid'))
            if kids is None:
                return "its shell's child programs could not be read"
            if kids:
                return (f"{len(kids)} program{'s' if len(kids) > 1 else ''} started from its shell "
                        f"{'are' if len(kids) > 1 else 'is'} still running (a background job or server)")
            return None
        return f'{program or "a program"} is running in it'

    def close(self, core, pane: str, caller=None) -> dict:
        if not ADDRESS.match(pane or ''):
            raise WriteRefused('pane must be an address like t2w')
        if '/' in pane:
            raise WriteRefused('closing works on this Mac only')
        info = core.call('terminal.get', {'terminal': pane}) or {}
        if not info:
            raise WriteRefused(f'{pane} is not a terminal on this Mac')
        never = self.protected(core, info, pane)
        if never:
            raise WriteRefused(f'{pane} cannot be closed: {never}')
        mine, busy = self.mine(info, pane, caller), self.busy(info)
        why = []
        if not mine:
            why.append('this app did not open it' + (' (or the bridge restarted since)' if pane not in self.opened else ''))
        if busy:
            why.append(f'it is busy: {busy}')
        before, live = _identity(info), info.get('state') == 'live'
        status = info.get('status') or {}
        card = (f'{caller_label(caller)} wants to close a terminal on this Mac'
                + (' (end its program, then remove it).' if live else ' (remove it; it has finished).')
                + f"\n\nRuns there: {_runs(info)}\nTerminal: {_clean(info.get('title')) or '(no title)'} "
                f"({pane}, {'live' if live else 'finished'}, {status.get('state') or 'no status'})\n"
                f"Folder: {_clean(info.get('cwd'))}\nWhere: {_clean((info.get('labels') or {}).get('where')) or '-'}")
        if why:
            card += '\nWhy you are asked: ' + '; '.join(why)

        def recheck():
            now = core.call('terminal.get', {'terminal': pane}) or {}
            if _identity(now) != before:
                return 'another terminal is on that address now'
            reason = self.protected(core, now, pane)
            if reason:
                return f'it is now protected: {reason}'
            if not why and self.busy(now):
                return f'it became busy: {self.busy(now)}'
            return None

        def act():
            now = core.call('terminal.get', {'terminal': pane}) or {}
            out = []
            if now.get('state') == 'live':
                out.append(self.desk._ok(self.desk.run([self.desk.hc, 'kill', '--json', pane])))
            out.append(self.desk._ok(self.desk.run([self.desk.hc, 'rm', '--json', pane])))
            with self.lock:
                self.opened.pop(pane, None)
            return '\n'.join(out)
        return self.desk._submit('close', card, act, why=why, recheck=recheck, caller=caller,
                                 force_box=bool(why), title=BOX_TITLE, recheck_always=True)
