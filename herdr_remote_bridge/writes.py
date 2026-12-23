"""Write requests from a remote chat app: typing into a terminal (pane). Opening and closing terminals
(terminals.py) use the same Desk, limits and log.

Who approves (config "write_approval"):
  every (default) - an Allow/Deny box on this Mac before every write: typing, opening and closing. Deny is the
        default button, and silence after 300 s means no.
  risky - ordinary typing and opening go at once (the tools are only marked destructive; the chat app decides
        whether to ask in the chat). Typing counts as safe only when the program in front is a known coding agent
        (KNOWN_AGENTS) that reports status. It is risky, and gets the box, when: no coding agent reports status;
        the program in front is a shell, python, node, ssh, sudo, an editor, anything not on KNOWN_AGENTS, or
        cannot be read; the agent is blocked or answer_dialog is set; the keys hold ctrl+c; or the text starts
        with ! /exit /quit /logout /permissions /approvals. Closing what this app did not open,
        or anything busy, always shows the box (terminals.py).
After an Allow the terminal is read again: a new risk, or a question that is gone, means nothing is sent.

Allow box off: `python -m herdr_remote_bridge allow-box off <client id>` lists a client in allow-box-off.json (0600,
state dir). A request from a listed client goes without the box; its risks are still logged and the result says the
owner turned the box off for this app. Closing what the app did not open, or anything busy, still shows the box.
The file is read on every request; missing or broken means the box is on. `allow-box on` (or "Turn the Allow box
on.command") empties it.

Terminals matching the config's "protected_terminals" patterns refuse typing before any box (terminals.py
protects them from closing too).

Either way: lengths are capped and refused (never trimmed), control characters are refused, at most 2 boxes waiting
and 20 requests an hour, nothing is retried, and each request and its outcome go to writes.log (0600) in the state
dir with the calling app's name and client id.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .redact import redact

WRITE_SCOPE = 'herdr.write'
MAX_PENDING = 2
MAX_PER_HOUR = 20
PANE_TEXT_MAX = 400
KEYS = re.compile(r'^(?:enter|esc|tab|space|backspace|up|down|left|right|ctrl\+c|[yn]|[0-9])$')
MAX_KEYS = 8
REQUEST = re.compile(r'^[0-9a-f]{10}$')
RISKY_TEXT = ('!', '/exit', '/quit', '/logout', '/permissions', '/approvals')
# Coding agents whose own prompt is in front when typing is safe. Matched against the foreground program's name.
KNOWN_AGENTS = {'claude', 'codex', 'gemini', 'opencode', 'aider', 'amp', 'goose', 'crush', 'qwen', 'cursor-agent',
                'antigravity', 'droid', 'copilot'}
SHELLS = {'sh', 'bash', 'zsh', 'fish', 'dash', 'ksh', 'tcsh', 'csh', 'nu', 'pwsh', 'xonsh', 'elvish'}
CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f]')
UNKNOWN_CALLER = ('an unknown app', 'none')
BOX_OFF_FILE = 'allow-box-off.json'


def box_off_clients(state_dir: Path) -> set[str]:
    """Clients the owner turned the Allow box off for. Missing or broken file: none (the box is on)."""
    try:
        clients = json.loads((Path(state_dir)/BOX_OFF_FILE).read_text())['clients']
    except (OSError, ValueError, KeyError, TypeError):
        return set()
    if not isinstance(clients, list) or not all(isinstance(c, str) and c for c in clients):
        return set()
    return set(clients)


def _write_box_off(state_dir: Path, clients: set[str]):
    path = Path(state_dir)/BOX_OFF_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump({'clients': sorted(clients)}, handle)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def allow_box_off(state_dir: Path, client: str) -> set[str]:
    clients = box_off_clients(state_dir) | {client}
    _write_box_off(state_dir, clients)
    return clients


def allow_box_on(state_dir: Path) -> bool:
    """The box comes back for every app. True if any app had it off."""
    had = bool(box_off_clients(state_dir))
    (Path(state_dir)/BOX_OFF_FILE).unlink(missing_ok=True)
    return had


def protected_match(info: dict, patterns) -> str | None:
    """The protected_terminals pattern this terminal's name, title or "where" label matches, or None."""
    import fnmatch
    name, title = str(info.get('name') or '').lower(), str(info.get('title') or '').lower()
    where = str((info.get('labels') or {}).get('where') or '').lower()
    for pattern in patterns or ():
        if any(v and fnmatch.fnmatchcase(v, pattern) for v in (name, title, where)):
            return f'it matches protected_terminals pattern {pattern!r}'
    return None


def caller_label(caller=None) -> str:
    name, client = caller or UNKNOWN_CALLER
    return f'{name} (client {client})'


def public_error(error) -> str:
    """Error text safe to hand to an app: local paths and the user name removed."""
    text = str(error)[:500]
    home = str(Path.home())
    text = text.replace(home, '~')
    text = re.sub(r'(?<![\w.])/(?:Users|home|private|var|tmp|opt|Volumes)/[^\s:\'",)]*', '<path>', text)
    user = os.environ.get('USER') or Path.home().name
    if user and len(user) > 2:
        text = re.sub(re.escape(user), '<user>', text, flags=re.I)
    return text


class WriteRefused(ValueError):
    pass


MAC_BOX = ('on run argv\n'
           'set answer to display dialog (item 1 of argv) with title "Remote Bridge for Herdr: typing into a terminal" '
           'buttons {"Deny", "Allow"} default button "Deny" cancel button "Deny" with icon caution '
           'giving up after (item 2 of argv as integer)\n'
           'if gave up of answer then return "TIMED_OUT"\n'
           'return button returned of answer\n'
           'end run')


PANE_BOX_TITLE = 'Remote Bridge for Herdr: typing into a terminal'


def mac_box_approver(text: str, timeout: int, title: str | None = None) -> str:
    """Allow/Deny box on this Mac, like auth.ask_on_mac: Deny is default, silence means no.
    title is a fixed string from this code (terminals.py), never from a caller.
    Returns approved, denied, timed_out or unreachable."""
    script = MAC_BOX if not title else MAC_BOX.replace(PANE_BOX_TITLE, title.replace('"', "'"))
    try:
        done = subprocess.run(['/usr/bin/osascript', '-e', script, text, str(max(1, int(timeout)))],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout+30)
    except (OSError, subprocess.TimeoutExpired):
        return 'unreachable'
    out = done.stdout.strip()
    if done.returncode == 0:
        return {'Allow': 'approved', 'TIMED_OUT': 'timed_out'}.get(out, 'denied')
    return 'denied' if '-128' in done.stderr else 'unreachable'


def pane_risks(info: dict, text: str = '', keys=(), answer_dialog: bool = False) -> list[str]:
    """Why typing here is risky. Empty means it may go without a box in "risky" mode."""
    why = []
    status = info.get('status') or {}
    argv = (info.get('foreground') or {}).get('argv') or []
    program = Path(str(argv[0])).name.lstrip('-').lower() if argv else ''
    if not status.get('app'):
        why.append('no coding agent is running there')
    elif program in SHELLS:
        why.append(f'a shell ({program}) is in the foreground, not the agent')
    elif not program:
        why.append('the program in front could not be read')
    elif program not in KNOWN_AGENTS:
        why.append(f'the program in front ({program}) is not a known coding agent')
    if status.get('state') == 'blocked':
        why.append('the agent is blocked on a question')
    if answer_dialog:
        why.append('it answers a question the program is showing')
    if 'ctrl+c' in keys:
        why.append('the keys include ctrl+c')
    head = text.lstrip().lower()
    if any(head.startswith(t) for t in RISKY_TEXT):
        why.append(f'the text starts with {next(t for t in RISKY_TEXT if head.startswith(t))}')
    return why


def _local_log(message: str):
    """Detail that may hold local paths or the user name: kept on this Mac (the service's error log), never sent."""
    import sys
    print(f'herdr-remote-bridge: {message}', file=sys.stderr, flush=True)


def run_command(argv: list[str], timeout: int = 120) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if k not in ('HC_TERMINAL_ID', 'HC_SCOPE')}
    env['PATH'] = f"{Path.home()}/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return 124, 'timed out'
    except OSError as error:
        _local_log(f'could not run {argv[0]}: {error}')
        return 127, 'the command could not be started (details are in the log on the Mac)'
    return done.returncode, (done.stdout + ('\n'+done.stderr if done.stderr else '')).strip()


@dataclass
class Request:
    id: str
    kind: str
    card: str
    action: object
    created: float
    asked: bool = True                     # False: not risky, sent without a box
    why: list = field(default_factory=list)
    recheck: object = None
    caller: tuple | None = None
    box_off: bool = False                  # would be asked, but the owner turned the box off for this app
    title: str | None = None               # the box's title when it is not about typing (terminals.py)
    status: str = 'waiting_for_owner'      # -> approved -> done | failed | changed ; or denied | timed_out | unreachable
    result: str | None = None
    finished: float | None = None
    event: threading.Event = field(default_factory=threading.Event)

    def view(self) -> dict:
        if self.asked and self.kind in ('open', 'close'):
            words = {'waiting_for_owner': 'Waiting for the owner to answer the box on their Mac.',
                     'approved': 'The owner allowed it; it is being done now.',
                     'done': 'The owner allowed it and it was done.',
                     'failed': 'The owner allowed it but it failed (not retried).',
                     'changed': 'The owner allowed it, but the target changed after they were asked, so nothing was done.',
                     'denied': 'The owner denied it. Nothing was done.',
                     'timed_out': 'The owner did not answer in time, so nothing was done.',
                     'unreachable': 'The owner could not be asked, so nothing was done.'}
        elif self.asked:
            words = {'waiting_for_owner': 'Waiting for the owner to answer the box on their Mac.',
                     'approved': 'The owner allowed it; it is being sent now.',
                     'done': 'The owner allowed it and it was sent.',
                     'failed': 'The owner allowed it but sending failed (not retried).',
                     'changed': 'The owner allowed it, but the terminal changed before sending, so nothing was sent.',
                     'denied': 'The owner denied it. Nothing was sent.',
                     'timed_out': 'The owner did not answer in time, so nothing was sent.',
                     'unreachable': 'The owner could not be asked, so nothing was sent.'}
        elif self.box_off:
            off = 'The owner turned the box off for this app, so they were not asked'
            words = {'waiting_for_owner': f'Being sent. {off}.', 'approved': f'Being sent. {off}.',
                     'done': f'Sent. {off}.', 'failed': f'Sending failed (not retried). {off}.',
                     'changed': f'The target changed before acting, so nothing was done. {off}.'}
        else:
            words = {'waiting_for_owner': 'Being sent (not risky, so the owner was not asked).',
                     'approved': 'Being sent (not risky, so the owner was not asked).',
                     'done': 'Sent. The owner was not asked: it is not a risky request.',
                     'failed': 'Sending failed (not retried). The owner was not asked.',
                     'changed': 'The target changed before acting, so nothing was done. The owner was not asked.'}
        return {'request': self.id, 'kind': self.kind, 'status': self.status, 'meaning': words[self.status],
                'asked_owner': self.asked, 'why_asked': (list(self.why) or None) if self.asked else None,
                'risks_not_asked': list(self.why) if self.box_off else None,
                'result': redact(self.result) if self.result else None,
                'check_again_with': None if self.event.is_set() else f'write_request_status("{self.id}")'}


class Desk:
    """Holds write requests while the owner decides. One background thread per request."""

    def __init__(self, state_dir: Path, approve, *, run=run_command, hc: str = 'hc', project_paths=None,
                 approve_timeout: int = 300, inline_wait: float = 40, status_wait: float = 25, clock=time.time,
                 ask_all: bool = True, protected_terminals=()):
        self.state_dir, self.approve, self.run = Path(state_dir), approve, run
        self.protected_terminals = tuple(str(p).lower() for p in protected_terminals or ())
        self.hc = hc
        self.project_paths = project_paths or (lambda: {})
        self.approve_timeout, self.inline_wait, self.clock = approve_timeout, inline_wait, clock
        self.status_wait, self.ask_all = status_wait, ask_all
        self.requests: dict[str, Request] = {}
        self.lock = threading.Lock()

    def pane(self, core, pane: str, text: str = '', keys: list[str] | None = None, answer_dialog: bool = False,
             caller=None) -> dict:
        from .hc import ADDRESS
        if not ADDRESS.match(pane or ''):
            raise WriteRefused('pane must be an address like t2w or other-mac/t11')
        text, keys = str(text or ''), [str(k).lower() for k in (keys or [])]
        if bool(text) == bool(keys):
            raise WriteRefused('give either text (sent with Enter) or keys, not both')
        if text and (len(text) > PANE_TEXT_MAX or CONTROL.search(text)):
            raise WriteRefused(f'text must be one line, at most {PANE_TEXT_MAX} characters, no control characters')
        if keys and (len(keys) > MAX_KEYS or not all(KEYS.match(k) for k in keys)):
            raise WriteRefused(f'keys: up to {MAX_KEYS} of enter, esc, tab, space, backspace, arrows, ctrl+c, y, n, 0-9')
        info = core.call('terminal.get', {'terminal': pane}) or {}
        if info.get('state') != 'live':
            raise WriteRefused(f'{pane} is not a live terminal')
        guarded = protected_match(info, self.protected_terminals)
        if guarded:
            raise WriteRefused(f'{pane} is protected: {guarded}')
        status = info.get('status') or {}
        what = status.get('app') or ((info.get('foreground') or {}).get('argv') or info.get('argv') or ['a program'])[0]
        where = f"{redact(info.get('title') or '')} ({pane}, {status.get('state') or 'no status'})"
        why = pane_risks(info, text, keys, answer_dialog)
        app = status.get('app') or f'no coding agent ({what})'
        if text:
            card = (f'{caller_label(caller)} wants to type into a terminal, then press Enter.\n\n'
                    f'App: {app}\nTerminal: {where}\nText: {text}')
            argv = [self.hc, 'send', '--json'] + (['--force'] if answer_dialog else []) + [pane, '--', text]
        else:
            card = (f'{caller_label(caller)} wants to press keys in a terminal.\n\n'
                    f"App: {app}\nTerminal: {where}\nKeys: {' '.join(keys)}")
            argv = [self.hc, 'keys', '--json', pane, *keys]
        if why:
            card += '\nWhy you are asked: ' + '; '.join(why)
        waiting = status.get('state') == 'blocked'   # a question was showing when the owner was asked

        def recheck():
            now = core.call('terminal.get', {'terminal': pane}) or {}
            if now.get('state') != 'live':
                return f'{pane} is no longer a live terminal'
            if waiting and (now.get('status') or {}).get('state') != 'blocked':
                return 'the question it was waiting on is gone'
            new = [w for w in pane_risks(now, text, keys, answer_dialog) if w not in why]
            return ('a new risk appeared: ' + '; '.join(new)) if new else None
        return self._submit('pane', card, lambda: self._ok(self.run(argv)), why=why, recheck=recheck, caller=caller)

    def status(self, request: str) -> dict:
        if not REQUEST.match(request or ''):
            raise WriteRefused('request must be an id returned by a write tool')
        item = self.requests.get(request)
        if not item:
            raise WriteRefused('no such request (they are forgotten when the bridge restarts)')
        item.event.wait(self.status_wait)
        return item.view()

    # ------------------------------------------------------------ machinery
    @staticmethod
    def _ok(outcome: tuple[int, str]) -> str:
        code, out = outcome
        if code:
            raise RuntimeError(f'exit {code}: {out[-400:]}')
        return out[-2000:] or 'ok'

    def _submit(self, kind: str, card: str, action, *, why=(), recheck=None, caller=None, force_box: bool = False,
                title: str | None = None, recheck_always: bool = False) -> dict:
        """force_box (close_terminal): always ask the owner, even for an app listed in allow-box-off.json.
        recheck_always (close_terminal): read the target again right before acting even when the owner was not asked."""
        now = self.clock()
        would_ask = self.ask_all or bool(why)
        box_off = (not force_box and would_ask
                   and (caller or UNKNOWN_CALLER)[1] in box_off_clients(self.state_dir))
        asked = force_box or (would_ask and not box_off)
        with self.lock:
            boxes = [r for r in self.requests.values() if r.asked and not r.event.is_set()]
            if asked and len(boxes) >= MAX_PENDING:
                raise WriteRefused(f'{len(boxes)} requests are already waiting for the owner; check them first')
            if sum(1 for r in self.requests.values() if now-r.created < 3600) >= MAX_PER_HOUR:
                raise WriteRefused(f'at most {MAX_PER_HOUR} write requests an hour')
            rid = secrets.token_hex(5)
            item = Request(rid, kind, f'{card}\n\nRequest {rid}', action, now, asked=asked, why=list(why),
                           recheck=recheck if (asked or recheck_always) else None, caller=caller, box_off=box_off, title=title)
            self.requests[rid] = item
        self._log(item, 'box_off' if box_off else 'asked' if asked else 'not_asked', card=item.card, why=item.why)
        threading.Thread(target=self._decide, args=(item,), daemon=True).start()
        item.event.wait(self.inline_wait)
        return item.view()

    def _decide(self, item: Request):
        try:
            if not item.asked:
                answer = 'approved'
            elif item.title:
                answer = self.approve(item.card, self.approve_timeout, title=item.title)
            else:
                answer = self.approve(item.card, self.approve_timeout)
        except Exception:  # a broken card means no
            answer = 'unreachable'
        changed = None
        if answer == 'approved' and item.recheck:
            try:
                changed = item.recheck()
            except Exception as error:  # cannot read it again: do not send
                _local_log(f'recheck failed for {item.id}: {error}')
                changed = 'could not read the terminal again'
        if answer != 'approved':
            item.status = answer if answer in ('denied', 'timed_out') else 'unreachable'
        elif changed:
            item.status, item.result = 'changed', changed
        else:
            item.status = 'approved'
            self._log(item, 'approved' if item.asked else 'sending')
            try:
                item.result, item.status = item.action(), 'done'
            except Exception as error:  # never retried
                _local_log(f'request {item.id} failed: {error}')
                item.result, item.status = public_error(error), 'failed'
        item.finished = self.clock()
        self._log(item, item.status, result=item.result)
        item.event.set()

    def _log(self, item: Request, event: str, **facts):
        path = self.state_dir/'writes.log'
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, 'a') as handle:
            name, client = item.caller or UNKNOWN_CALLER
            handle.write(json.dumps({'at': datetime.now().astimezone().isoformat(timespec='seconds'),
                                     'request': item.id, 'kind': item.kind, 'app': name, 'client_id': client,
                                     'asked_owner': item.asked, 'event': event, **facts})+'\n')
