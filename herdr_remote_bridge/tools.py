"""The tools a remote Claude can call.

Every tool is declared with @read_tool or @write_tool. register() adds read tools always and write
tools only when write access is on (config "enable_write" plus HERDR_BRIDGE_ENABLE_WRITE=1). Write tools
also need the caller's token to carry the herdr.write scope. They are marked destructive; the chat app decides
whether to ask in the chat. The Allow box on this Mac follows the "write_approval" setting (writes.py). Everything that leaves this Mac passes through redact().
"""
from __future__ import annotations

import time
from collections import deque
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from .hc import ADDRESS, Core, HerdrError
from .redact import redact

READ_TOOLS: list = []
WRITE_TOOLS: list = []
MAX_LINES = 400
MAX_CHARS = 60_000
STATES = ('working', 'blocked', 'done', 'idle', 'error', 'unknown')


def read_tool(fn):
    READ_TOOLS.append(fn)
    return fn


def write_tool(fn):
    WRITE_TOOLS.append(fn)
    return fn


def _ago(ms):
    if not ms:
        return None
    seconds = max(0, int(time.time()-ms/1000))
    return f'{seconds}s ago' if seconds < 120 else f'{seconds//60}m ago' if seconds < 7200 else f'{seconds//3600}h ago'


def _machine(address: str) -> str:
    return address.split('/', 1)[0] if '/' in address else 'this Mac'


def _panes(node, out):
    if not isinstance(node, dict):
        return out
    content = node.get('content') or {}
    if content.get('terminal'):
        out.append(content['terminal'])
    for child in node.get('children') or []:
        _panes(child, out)
    return out


def _terminal_view(t: dict) -> dict:
    status = t.get('status') or {}
    fg = t.get('foreground') or {}
    return {
        'pane': t.get('address'),
        'machine': _machine(t.get('address', '')),
        'program': status.get('app') or (fg.get('argv') or [None])[0] or (t.get('argv') or [None])[0],
        'state': status.get('state') if status else None,
        'message': redact(status.get('msg') or '') or None,
        'title': redact(t.get('title') or '') or None,
        'where': redact((t.get('labels') or {}).get('where') or '') or None,
        'cwd': t.get('cwd'),
        'live': t.get('state') == 'live',
        'status_changed': _ago(t.get('status_ms')),
    }


def _list(core: Core) -> dict:
    return core.call('terminal.list') or {}


# ---------------------------------------------------------------- READ TOOLS

@read_tool
def herdr_status(core: Core) -> dict:
    """Herdr's health on the owner's Mac: core version and uptime, live and finished terminal counts, the other
    machines it connects to and whether they are connected, and how many agents are in each state."""
    status = core.call('server.status') or {}
    machines = (core.call('machine.list') or {}).get('machines', [])
    terminals = _list(core).get('terminals', [])
    states: dict = {}
    for t in terminals:
        state = (t.get('status') or {}).get('state')
        if state:
            states[state] = states.get(state, 0)+1
    return {
        'core': (status.get('core') or {}).get('name'),
        'version': status.get('version'),
        'uptime_hours': round((status.get('uptime_ms') or 0)/3_600_000, 1),
        'live_terminals': status.get('live'),
        'finished_terminals': status.get('finished'),
        'machines': [{'name': m.get('name'), 'state': m.get('state'), 'version': m.get('version')} for m in machines],
        'agents_by_state': states,
    }


@read_tool
def list_layout(core: Core) -> dict:
    """The owner's Herdr layout: machines (sessions), spaces, the tabs in each space and the panes in each tab,
    with what runs in each pane and its agent state. Panes not placed in any tab are listed under 'other'."""
    doc = (core.call('doc.get', {'name': 'herdr-app'}) or {}).get('value') or {}
    terminals = {t.get('address'): t for t in _list(core).get('terminals', [])}
    placed, spaces = set(), []
    for space in doc.get('spaces') or []:
        tabs = []
        for tab in space.get('tabs') or []:
            panes = []
            for address in _panes(tab.get('root'), []):
                placed.add(address)
                t = terminals.get(address)
                panes.append(_terminal_view(t) if t else {'pane': address, 'live': False})
            tabs.append({'tab': redact(tab.get('name') or ''), 'panes': panes})
        spaces.append({'space': redact(space.get('name') or ''), 'folder': space.get('folder'), 'tabs': tabs})
    other = [_terminal_view(t) for a, t in terminals.items() if a not in placed]
    machines = ['this Mac'] + [m.get('name') for m in (core.call('machine.list') or {}).get('machines', [])]
    return {'machines': machines, 'spaces': spaces, 'other': other}


@read_tool
def list_agents(core: Core, state: str = 'any') -> dict:
    """Coding agents (Claude Code, Codex, Antigravity, OpenCode and others that report status) across the owner's
    machines, with state: working, blocked (waiting on an approval or a question), done (finished, not seen
    yet), idle, error. Optional state filter; 'any' lists all."""
    state = (state or 'any').lower()
    if state != 'any' and state not in STATES:
        raise ValueError(f"state must be 'any' or one of {', '.join(STATES)}")
    agents = []
    for t in _list(core).get('terminals', []):
        view = _terminal_view(t)
        if not (t.get('status') or {}).get('app'):
            continue
        if state != 'any' and view['state'] != state:
            continue
        agents.append(view)
    order = {s: i for i, s in enumerate(('blocked', 'error', 'working', 'done', 'idle'))}
    agents.sort(key=lambda a: (order.get(a['state'], 9), a['pane']))
    return {'count': len(agents), 'agents': agents}


@read_tool
def read_pane(core: Core, pane: str, lines: int = 60) -> str:
    """The last lines of one pane's output (its screen plus history), with secrets removed. pane is an
    address from list_agents or list_layout, such as t2w or other-mac/t11. lines: 1 to 400, default 60."""
    if not ADDRESS.match(pane or ''):
        raise ValueError('pane must be an address like t2w or other-mac/t11')
    lines = max(1, min(int(lines), MAX_LINES))
    result = core.call('terminal.read', {'terminal': pane, 'lines': lines}) or {}
    text = (result.get('text') or '').rstrip('\n')
    kept = '\n'.join(text.split('\n')[-lines:])
    if len(kept) > MAX_CHARS:
        kept = kept[-MAX_CHARS:]
    return redact(kept)


@read_tool
def wait_for_terminal(core: Core, pane: str, text: str = '', state: str = '', seconds: int = 45, *,
                      terms=None) -> dict:
    """Wait (reading only) until one terminal shows some text or reaches a state, at most 45 seconds. Give
    either text (one line, up to 200 characters, looked for in the screen with secrets removed) or state: idle,
    done, working, blocked, finished or not_working. Returns matched true/false, the state and the last lines
    (secrets removed). Ends early when the terminal finishes."""
    from .terminals import Terminals
    return (terms or Terminals(None)).wait(core, pane, text, state, seconds)


@read_tool
def recent_logs(core: Core, log: str = 'core', lines: int = 100, *, log_files: dict | None = None) -> str:
    """Recent lines of Herdr's own logs on this Mac, with secrets removed. log: 'core' (herdr-core) or
    'holder' (the process that keeps terminals alive). lines: 1 to 500, default 100."""
    files = log_files or {}
    if log not in files:
        raise ValueError(f"log must be one of: {', '.join(sorted(files))}")
    path = Path(files[log])
    if not path.exists():
        return f'(no {log} log yet)'
    lines = max(1, min(int(lines), 500))
    with path.open('r', errors='replace') as handle:
        tail = deque(handle, maxlen=lines)
    text = ''.join(tail)
    return redact(text[-MAX_CHARS:]) or f'({log} log is empty)'


# ---------------------------------------------------------------- WRITE TOOLS
# Loaded only when write access is on and callable only with the herdr.write scope. They are marked
# destructive (the chat app decides whether to ask in the chat); then writes.Desk carries it out, with an
# Allow/Deny box on this Mac before every write ("every", the default) or only for risky ones ("risky").

@write_tool
def type_in_pane(core: Core, pane: str, text: str = '', keys: list[str] | None = None,
                 answer_dialog: bool = False, *, desk=None, caller=None) -> dict:
    """Type into one terminal: either text (one line, up to 400 characters, then Enter) or up to 8 keys
    (enter, esc, tab, space, backspace, up, down, left, right, ctrl+c, y, n, 0-9). pane is an address from
    list_agents. Text normally waits while the program shows a question; answer_dialog=true types anyway
    (to answer it). Only type what the owner asked for in this conversation. It may wait for the owner's Allow in
    a box on their Mac (always, or only for risky typing, as they chose); the result says whether they were
    asked (asked_owner)."""
    return desk.pane(core, pane, text, keys, answer_dialog, caller=caller)


@write_tool
def write_request_status(core: Core, request: str, *, desk=None, caller=None) -> dict:
    """How a write request ended: done, failed, changed (allowed, but the terminal changed so nothing was sent),
    denied, timed_out, unreachable or still waiting_for_owner. asked_owner says if a box was shown.
    request is the id a write tool returned. Waits up to 25 seconds for news."""
    return desk.status(request)


write_request_status.read_only = True


@write_tool
def open_terminal(core: Core, kind: str, project: str, label: str = '', *, terms=None, caller=None) -> dict:
    """Open one terminal in Herdr on this Mac, in a project folder the owner listed. kind: shell, claude or codex
    (started with no flags, so the agents keep their normal permission prompts; no other command can be run).
    project: a name from the owner's projects list (an unknown name is refused with the known ones). label: up to
    60 characters, shown in Herdr. The result holds the new terminal's address. Only open what the owner asked
    for in this conversation."""
    return terms.open(core, kind, project, label, caller=caller)


@write_tool
def close_terminal(core: Core, pane: str, *, terms=None, caller=None) -> dict:
    """Close one terminal on this Mac (end its program, then remove it). A terminal this app opened that is idle
    needs no box in "risky" mode; every other one waits for the owner's Allow in a box on their Mac that names
    what runs there, always, for every app. Herdr's own, this bridge's own and terminals the owner protected are
    refused. If a different terminal is on that address after the owner answers, nothing is closed. Use
    write_request_status with the returned id to see how it ended. Only close what the owner asked for in this
    conversation."""
    return terms.close(core, pane, caller=caller)


def calling_app(client_name=None) -> tuple[str, str]:
    """(app name, OAuth client id) of the caller, from its access token. Unknown parts say so."""
    from mcp.server.auth.middleware.auth_context import get_access_token
    token = get_access_token()
    client = (token.client_id if token else None) or 'none'
    from .writes import CONTROL
    name = (client_name(client) if client_name and client != 'none' else None) or 'an unknown app'
    clean = lambda v, n: ' '.join(CONTROL.sub(' ', redact(str(v))).split())[:n]   # names come from registration
    return clean(name, 60) or 'an unknown app', clean(client, 80) or 'none'


def has_write_scope() -> bool:
    """True only when the caller's OAuth token carries herdr.write. No token (or no context) means no."""
    from mcp.server.auth.middleware.auth_context import get_access_token
    from .writes import WRITE_SCOPE
    token = get_access_token()
    return bool(token and WRITE_SCOPE in (token.scopes or []))


def register(server, core: Core, *, allow_write: bool = False, log_files: dict | None = None,
             desk=None, scope_check=has_write_scope, client_name=None, caller_of=calling_app,
             terms=None) -> list[str]:
    import functools
    import inspect
    from .writes import WriteRefused
    if allow_write and desk is None:
        raise ValueError('write tools need a Desk')
    if terms is None:
        from .terminals import Terminals
        terms = Terminals(desk)
    names = []
    chosen = [(fn, True) for fn in READ_TOOLS] + (
        [(fn, getattr(fn, 'read_only', False)) for fn in WRITE_TOOLS] if allow_write else [])
    for fn, read_only in chosen:
        params = [p for name, p in inspect.signature(fn).parameters.items()
                  if name != 'core' and p.kind != inspect.Parameter.KEYWORD_ONLY]

        def bound(*args, _fn=fn, **kwargs):
            try:
                if _fn in WRITE_TOOLS:
                    if not scope_check():
                        raise ValueError('this connection is read-only: remove the connector and add it again, '
                                         'then choose Allow read + write on the Mac')
                    tie = {'terms': terms} if _fn in (open_terminal, close_terminal) else {'desk': desk}
                    return _fn(core, *args, **tie, caller=caller_of(client_name), **kwargs)
                if _fn is recent_logs:
                    return _fn(core, *args, log_files=log_files, **kwargs)
                if _fn is wait_for_terminal:
                    return _fn(core, *args, terms=terms, **kwargs)
                return _fn(core, *args, **kwargs)
            except (HerdrError, ValueError, WriteRefused) as error:
                # ToolError shows Claude the reason (bad address, unknown pane); other crashes stay generic.
                from .writes import public_error
                raise ToolError(redact(public_error(error))) from None
        functools.update_wrapper(bound, fn)
        bound.__signature__ = inspect.Signature(params, return_annotation=inspect.signature(fn).return_annotation)
        bound.__annotations__ = {k: v for k, v in fn.__annotations__.items()
                                 if k not in ('core', 'log_files', 'desk', 'caller', 'terms')}
        server.tool(name=fn.__name__, annotations=ToolAnnotations(
            read_only_hint=read_only, destructive_hint=not read_only, idempotent_hint=read_only,
            open_world_hint=False))(bound)
        names.append(fn.__name__)
    return names
