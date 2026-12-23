"""open_terminal / wait_for_terminal / close_terminal: fake herdr-core and fake commands only, never a live terminal."""
import json
import time

import pytest

from herdr_remote_bridge import tools, writes
from herdr_remote_bridge.terminals import BOX_TITLE, Terminals
from herdr_remote_bridge.writes import Desk, WriteRefused

ME = ('Claude', 'client-me')
OTHER = ('Gemini', 'client-other')
CREATED = 1797986017793


class Box:
    """The owner's Allow box. answer: approved, denied, timed_out, unreachable."""

    def __init__(self, answer='approved', on_ask=None):
        self.answer, self.on_ask, self.cards, self.titles = answer, on_ask, [], []

    def __call__(self, text, timeout, title=None):
        self.cards.append(text)
        self.titles.append(title)
        if self.on_ask:
            self.on_ask()
        return self.answer


class Core:
    """herdr-core over the read-only socket: terminal.get and terminal.read only."""

    def __init__(self):
        self.terms, self.screens, self.calls = {}, {}, []

    def call(self, method, params=None):
        self.calls.append(method)
        assert method in ('terminal.get', 'terminal.read'), method
        t = params['terminal']
        if method == 'terminal.read':
            return {'text': self.screens.get(t, '')}
        if t not in self.terms:
            raise writes.WriteRefused(f'no terminal "{t}"')   # stands in for HerdrError not_found
        return dict(self.terms[t])


class Runner:
    """hc commands. `hc run` answers like the real one and adds the terminal to the fake core."""

    def __init__(self, core, address='t5a'):
        self.core, self.address, self.calls = core, address, []

    def __call__(self, argv, timeout=120):
        self.calls.append(list(argv))
        if argv[1] == 'run':
            name = argv[argv.index('--name')+1]
            labels = dict(a.split('=', 1) for a in argv[argv.index('--name'):] if '=' in a and not a.startswith('-'))
            program = argv[argv.index('--')+1:] if '--' in argv else ['/bin/zsh', '-l']
            self.core.terms[self.address] = {
                'address': self.address, 'name': name, 'created_ms': CREATED, 'pid': 4242, 'state': 'live',
                'labels': labels, 'argv': program, 'foreground': {'argv': ['/bin/zsh'] if not program[0:1] == ['claude']
                                                                  and not program[0:1] == ['codex'] else program},
                'status': {'app': 'claude-code', 'state': 'idle'} if program == ['claude'] else None,
                'cwd': argv[argv.index('--cwd')+1], 'title': 'zsh', 'parent': None}
            return 0, json.dumps({'address': self.address, 'name': name, 'state': 'live'})
        if argv[1] == 'kill':
            self.core.terms[argv[-1]]['state'] = 'finished'
            return 0, json.dumps({'address': argv[-1], 'state': 'finished'})
        if argv[1] == 'rm':
            self.core.terms.pop(argv[-1], None)
            return 0, json.dumps({'removed': argv[-1]})
        return 1, 'unexpected'


def setup(tmp_path, box=None, children=lambda pid: [], ask_all=False, protected_terminals=()):
    """"risky" mode unless ask_all=True (the shipped default "every" is tested below)."""
    core = Core()
    runner = Runner(core)
    desk = Desk(tmp_path, box or Box(), run=runner, hc='hc', ask_all=ask_all,
                project_paths=lambda: {'example-app': '/tmp/Example App'}, inline_wait=2)
    return core, runner, desk, Terminals(desk, own_terminal='', children=children, protected_terminals=protected_terminals)


def closes(runner):
    return [c for c in runner.calls if c[1] in ('kill', 'rm')]


def log_of(path):
    return [json.loads(l) for l in (path/'writes.log').read_text().splitlines()]


# ------------------------------------------------------------------ open
@pytest.mark.parametrize('kind,tail', [('shell', []), ('claude', ['--', 'claude']), ('codex', ['--', 'codex'])])
def test_open_runs_only_the_fixed_program_with_no_flags_in_the_project_folder(tmp_path, kind, tail):
    core, runner, desk, terms = setup(tmp_path)
    result = terms.open(core, kind, 'example-app', 'Review pass', caller=ME)
    assert result['status'] == 'done' and result['asked_owner'] is False and 't5a' in result['result']
    argv = runner.calls[0]
    name = argv[argv.index('--name')+1]
    assert name.startswith(f'hrb-{kind}-')
    assert argv == ['hc', 'run', '--bg', '--json', '--no-parent', '--no-notify', '--name', name,
                    '--cwd', '/tmp/Example App', '--label', 'where=example-app / Review pass',
                    '--label', 'herdr.project=example-app', '--label', 'herdr.opened_by=herdr-remote-bridge'] + tail
    assert terms.opened['t5a']['client'] == 'client-me'


@pytest.mark.parametrize('kind,project,label', [
    ('bash -c rm', 'example-app', ''), ('claude --dangerously-skip-permissions', 'example-app', ''),
    ('zsh', 'example-app', ''), ('shell', 'nope', ''), ('shell', 'example-app', 'x'*61),
    ('shell', 'example-app', 'a\x1bb')])
def test_open_refuses_free_commands_flags_unknown_projects_and_bad_labels(tmp_path, kind, project, label):
    core, runner, desk, terms = setup(tmp_path)
    with pytest.raises(WriteRefused):
        terms.open(core, kind, project, label, caller=ME)
    assert runner.calls == []


# ------------------------------------------------------------------ close: no box only for own + idle
def test_own_idle_terminal_closes_without_a_box_and_is_logged(tmp_path):
    box = Box()
    core, runner, desk, terms = setup(tmp_path, box)
    terms.open(core, 'shell', 'example-app', caller=ME)
    result = terms.close(core, 't5a', caller=ME)
    assert result['status'] == 'done' and result['asked_owner'] is False
    assert closes(runner) == [['hc', 'kill', '--json', 't5a'], ['hc', 'rm', '--json', 't5a']]
    assert box.cards == [] and 't5a' not in terms.opened
    assert [e['kind'] for e in log_of(tmp_path)].count('close') == 3


def test_box_for_a_pane_the_caller_did_not_open_even_with_the_allow_box_off(tmp_path):
    box = Box('approved')
    core, runner, desk, terms = setup(tmp_path, box)
    writes.allow_box_off(tmp_path, 'client-me')
    core.terms['t30'] = {'address': 't30', 'name': None, 'created_ms': 5, 'pid': 7, 'state': 'live', 'labels': {},
                         'argv': ['/bin/zsh'], 'foreground': {'argv': ['/bin/zsh']}, 'title': 'zsh', 'cwd': '/tmp/example'}
    result = terms.close(core, 't30', caller=ME)
    assert result['asked_owner'] is True and result['status'] == 'done'
    assert box.titles == [BOX_TITLE] and 'this app did not open it' in box.cards[0]
    assert 'Runs there: /bin/zsh' in box.cards[0]
    assert log_of(tmp_path)[0]['event'] == 'asked'


def test_box_for_a_busy_own_pane_even_with_the_allow_box_off(tmp_path):
    box = Box('approved')
    core, runner, desk, terms = setup(tmp_path, box)
    writes.allow_box_off(tmp_path, 'client-me')
    terms.open(core, 'claude', 'example-app', caller=ME)
    core.terms['t5a']['status'] = {'app': 'claude-code', 'state': 'working'}
    result = terms.close(core, 't5a', caller=ME)
    assert result['asked_owner'] is True and result['status'] == 'done'
    assert 'it is busy: the agent is working' in box.cards[0] and 'claude-code (claude)' in box.cards[0]
    assert 'this app did not open it' not in box.cards[0]


def test_box_for_a_shell_running_a_program_in_an_own_pane(tmp_path):
    box = Box('denied')
    core, runner, desk, terms = setup(tmp_path, box)
    terms.open(core, 'shell', 'example-app', caller=ME)
    core.terms['t5a']['foreground'] = {'argv': ['npm', 'run', 'dev']}
    result = terms.close(core, 't5a', caller=ME)
    assert result['asked_owner'] is True and 'npm is running in it' in box.cards[0]
    assert closes(runner) == []


@pytest.mark.parametrize('kids,why', [
    ([5001], '1 program started from its shell is still running (a background job or server)'),
    ([5001, 5002], '2 programs started from its shell are still running'),
    (None, "its shell's child programs could not be read")])
def test_box_for_an_own_shell_with_child_processes_or_unreadable_children(tmp_path, kids, why):
    box = Box('denied')
    asked = []
    core, runner, desk, terms = setup(tmp_path, box, children=lambda pid: asked.append(pid) or kids)
    writes.allow_box_off(tmp_path, 'client-me')
    terms.open(core, 'shell', 'example-app', caller=ME)
    result = terms.close(core, 't5a', caller=ME)
    assert asked == [4242] and result['asked_owner'] is True and result['status'] == 'denied'
    assert f'it is busy: {why}' in box.cards[0] and 'this app did not open it' not in box.cards[0]
    assert closes(runner) == [] and 't5a' in core.terms


def test_own_idle_shell_that_starts_a_child_before_closing_is_not_closed(tmp_path):
    looks = []
    core, runner, desk, terms = setup(tmp_path, children=lambda pid: looks.append(pid) or ([] if len(looks) == 1 else [77]))
    terms.open(core, 'shell', 'example-app', caller=ME)
    result = terms.close(core, 't5a', caller=ME)
    assert result['asked_owner'] is False and result['status'] == 'changed' and 'became busy' in result['result']
    assert closes(runner) == []


def test_child_pids_reads_real_children_and_fails_closed(monkeypatch):
    import os
    import subprocess
    from herdr_remote_bridge import terminals
    sleeper = subprocess.Popen(['/bin/sleep', '30'])
    try:
        assert sleeper.pid in terminals.child_pids(os.getpid())
    finally:
        sleeper.kill()
        sleeper.wait()
    assert terminals.child_pids(sleeper.pid) == []        # a gone process has no children
    for bad in (None, 'x', True, 0, 1):
        assert terminals.child_pids(bad) is None

    def broken(*a, **k):
        raise OSError('no ps')
    monkeypatch.setattr(terminals.subprocess, 'run', broken)
    assert terminals.child_pids(os.getpid()) is None
    monkeypatch.setattr(terminals.subprocess, 'run',
                        lambda *a, **k: subprocess.CompletedProcess(a, 1, stdout='', stderr='denied'))
    assert terminals.child_pids(os.getpid()) is None
    # A Terminals built with the real reader treats unreadable children as busy.
    assert 'could not be read' in Terminals(None).busy({'state': 'live', 'pid': 4242, 'foreground': {'argv': ['zsh']}})


def test_another_app_that_opened_it_does_not_count_as_this_app(tmp_path):
    box = Box('denied')
    core, runner, desk, terms = setup(tmp_path, box)
    terms.open(core, 'shell', 'example-app', caller=OTHER)
    result = terms.close(core, 't5a', caller=ME)
    assert result['asked_owner'] is True and closes(runner) == []


@pytest.mark.parametrize('answer', ['denied', 'timed_out', 'unreachable', 'weird'])
def test_deny_or_silence_closes_nothing(tmp_path, answer):
    core, runner, desk, terms = setup(tmp_path, Box(answer))
    core.terms['t30'] = {'address': 't30', 'name': 'x', 'created_ms': 5, 'pid': 7, 'state': 'live', 'labels': {},
                         'foreground': {'argv': ['/bin/zsh']}}
    result = terms.close(core, 't30', caller=ME)
    assert result['asked_owner'] is True and result['status'] in ('denied', 'timed_out', 'unreachable')
    assert closes(runner) == [] and 't30' in core.terms
    assert 'Nothing was done' in result['meaning'] or 'nothing was done' in result['meaning']


def test_a_reused_pane_id_is_not_this_apps_terminal(tmp_path):
    box = Box('denied')
    core, runner, desk, terms = setup(tmp_path, box)
    terms.open(core, 'shell', 'example-app', caller=ME)
    # Ours ended; Herdr gave the address to a new terminal, even one copying our name and label.
    core.terms['t5a'] = dict(core.terms['t5a'], created_ms=CREATED+60_000, pid=9999)
    result = terms.close(core, 't5a', caller=ME)
    assert result['asked_owner'] is True and 'this app did not open it' in box.cards[0]
    assert closes(runner) == []


def test_a_terminal_swapped_on_the_address_after_allow_is_not_closed(tmp_path):
    core, runner, desk, terms = setup(tmp_path)
    core.terms['t30'] = {'address': 't30', 'name': 'a', 'created_ms': 5, 'pid': 7, 'state': 'live', 'labels': {},
                         'foreground': {'argv': ['/bin/zsh']}}
    desk.approve = Box('approved', on_ask=lambda: core.terms.__setitem__('t30', dict(core.terms['t30'], created_ms=6, pid=8)))
    result = terms.close(core, 't30', caller=ME)
    assert result['status'] == 'changed' and 'another terminal' in result['result']
    assert closes(runner) == []


def test_own_idle_terminal_that_turns_busy_before_closing_is_not_closed(tmp_path):
    core, runner, desk, terms = setup(tmp_path)
    terms.open(core, 'claude', 'example-app', caller=ME)
    real = terms.busy
    calls = []

    def busy_on_second_look(info):
        calls.append(1)
        return None if len(calls) == 1 else real(dict(info, status={'app': 'claude-code', 'state': 'working'}))
    terms.busy = busy_on_second_look
    result = terms.close(core, 't5a', caller=ME)
    assert result['asked_owner'] is False and result['status'] == 'changed' and 'became busy' in result['result']
    assert closes(runner) == []


def test_a_finished_own_terminal_is_only_removed(tmp_path):
    core, runner, desk, terms = setup(tmp_path)
    terms.open(core, 'shell', 'example-app', caller=ME)
    core.terms['t5a']['state'] = 'finished'
    assert terms.close(core, 't5a', caller=ME)['status'] == 'done'
    assert closes(runner) == [['hc', 'rm', '--json', 't5a']]


@pytest.mark.parametrize('info,why', [
    ({'name': 'prod-db', 'status': {'app': 'claude-code', 'state': 'idle'}}, 'protected_terminals'),
    ({'name': 'x', 'title': 'Keep Me Open', 'argv': ['python3', 'server.py']}, 'protected_terminals'),
    ({'name': 'y', 'labels': {'where': 'Release / Deploy'}}, 'protected_terminals'),
    ({'name': None, 'argv': ['/opt/example/bin/hc', 'events']}, 'Herdr'),
    ({'name': None, 'argv': ['/tmp/herdr-remote-bridge/venv/bin/python', '-m', 'herdr_remote_bridge']}, 'bridge'),
])
def test_bridge_herdr_and_protected_terminals_terminals_are_refused_before_any_box(tmp_path, info, why):
    box = Box('approved')
    core, runner, desk, terms = setup(tmp_path, box, protected_terminals=('prod-*', 'keep me*', 'release /*'))
    core.terms['t40'] = {'address': 't40', 'created_ms': 1, 'pid': 2, 'state': 'live', 'labels': {},
                         'foreground': {'argv': ['/bin/zsh']}, **info}
    with pytest.raises(WriteRefused, match=why):
        terms.close(core, 't40', caller=ME)
    assert box.cards == [] and closes(runner) == []


def test_the_bridges_own_terminal_id_and_other_machines_are_refused(tmp_path):
    core, runner, desk, terms = setup(tmp_path)
    terms.own_terminal = 't40'
    core.terms['t40'] = {'address': 't40', 'state': 'live', 'foreground': {'argv': ['/bin/zsh']}}
    with pytest.raises(WriteRefused, match='bridge'):
        terms.close(core, 't40', caller=ME)
    with pytest.raises(WriteRefused, match='this Mac only'):
        terms.close(core, 'other-mac/t11', caller=ME)
    assert closes(runner) == []


def test_open_and_close_count_in_the_hourly_limit(tmp_path):
    core, runner, desk, terms = setup(tmp_path)
    for _ in range(writes.MAX_PER_HOUR - 1):
        terms.open(core, 'shell', 'example-app', caller=ME)
    terms.close(core, 't5a', caller=ME)
    with pytest.raises(WriteRefused, match='an hour'):
        terms.open(core, 'shell', 'example-app', caller=ME)
    kinds = {e['kind'] for e in log_of(tmp_path)}
    assert kinds == {'open', 'close'}


# ------------------------------------------------------------------ wait (read-only)
def test_wait_for_state_and_text_reads_only_and_redacts(tmp_path):
    core, runner, desk, terms = setup(tmp_path)
    core.terms['t30'] = {'address': 't30', 'state': 'live', 'status': {'app': 'codex', 'state': 'idle'}}
    core.screens['t30'] = 'ready\nexport OPENAI_API_KEY=sk-abcdefghijklmnopqrstuv\nTests: 12 passed\n'
    t = Terminals(None, sleep=lambda s: None)
    got = t.wait(core, 't30', state='idle')
    assert got['matched'] is True and got['state'] == 'idle' and 'sk-abcdefghijklmnopqrstuv' not in got['last_lines']
    assert t.wait(core, 't30', text='12 passed')['matched'] is True
    assert set(core.calls) == {'terminal.get', 'terminal.read'} and runner.calls == []


def test_wait_cannot_be_used_to_guess_a_secret(tmp_path):
    core, runner, desk, terms = setup(tmp_path)
    core.terms['t30'] = {'address': 't30', 'state': 'live', 'status': None}
    core.screens['t30'] = 'export OPENAI_API_KEY=sk-abcdefghijklmnopqrstuv\n'
    clock = iter(range(0, 1000))
    t = Terminals(None, clock=lambda: next(clock), sleep=lambda s: None)
    assert t.wait(core, 't30', text='sk-abcdefghij', timeout=3)['matched'] is False


def test_wait_stops_at_45_seconds_and_when_the_terminal_finishes(tmp_path):
    core, runner, desk, terms = setup(tmp_path)
    core.terms['t30'] = {'address': 't30', 'state': 'live', 'status': {'app': 'codex', 'state': 'working'}}
    now = [0.0]
    t = Terminals(None, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0]+s))
    got = t.wait(core, 't30', state='idle', timeout=600)
    assert got['matched'] is False and got['waited_seconds'] == 45
    core.terms['t30']['state'] = 'finished'
    assert t.wait(core, 't30', text='never')['state'] == 'finished'


@pytest.mark.parametrize('kw', [{}, {'text': 'a', 'state': 'idle'}, {'state': 'gone'}, {'text': 'a\nb'},
                                {'text': 'x'*201}])
def test_wait_refuses_bad_requests(tmp_path, kw):
    with pytest.raises(WriteRefused):
        Terminals(None).wait(Core(), 't30', **kw)


def test_tools_register_open_close_as_destructive_writes_and_wait_as_read(tmp_path, fake_core):
    from herdr_remote_bridge.hc import Core as RealCore

    class Server:
        def __init__(self):
            self.tools = []

        def tool(self, name, annotations):
            self.tools.append((name, annotations))
            return lambda fn: fn
    server = Server()
    core, runner, desk, terms = setup(tmp_path)
    tools.register(server, RealCore(fake_core.path), allow_write=True, desk=desk, terms=terms)
    ann = dict(server.tools)
    assert ann['open_terminal'].destructive_hint and ann['close_terminal'].destructive_hint
    assert ann['wait_for_terminal'].read_only_hint and not ann['wait_for_terminal'].destructive_hint


# ------------------------------------------------------------------ "every" mode (the default)
def test_every_mode_asks_before_opening_and_before_closing_its_own_idle_terminal(tmp_path):
    box = Box('approved')
    core, runner, desk, terms = setup(tmp_path, box, ask_all=True)
    opened = terms.open(core, 'shell', 'example-app', caller=ME)
    assert opened['status'] == 'done' and opened['asked_owner'] is True and len(box.cards) == 1
    assert 'wants to open a terminal' in box.cards[0]
    address = next(iter(terms.opened))
    closed = terms.close(core, address, caller=ME)
    assert closed['status'] == 'done' and closed['asked_owner'] is True and len(box.cards) == 2


def test_every_mode_deny_opens_nothing(tmp_path):
    core, runner, desk, terms = setup(tmp_path, Box('denied'), ask_all=True)
    result = terms.open(core, 'claude', 'example-app', caller=ME)
    assert result['status'] == 'denied' and [c for c in runner.calls if c[1] == 'run'] == []
