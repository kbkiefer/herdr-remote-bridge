"""Write requests: nothing happens without the owner's Allow (every write by default), the box shows exactly what
is sent, limits hold. All data here is invented."""
import json
import threading
import time
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from herdr_remote_bridge import tools
from herdr_remote_bridge import writes
from herdr_remote_bridge.writes import Desk, WriteRefused


class Box:
    """Stands in for the Allow/Deny box on the Mac. answer: approved, denied, timed_out, unreachable."""

    def __init__(self, answer='approved', delay=0):
        self.answer, self.delay, self.cards = answer, delay, []

    def __call__(self, text, timeout, title=None):
        self.cards.append(text)
        time.sleep(self.delay)
        return self.answer





class Runner:
    def __init__(self, code=0, out='{"ok":true}'):
        self.code, self.out, self.calls = code, out, []

    def __call__(self, argv, timeout=120):
        self.calls.append(list(argv))
        return self.code, self.out


SAFE = {'state': 'live', 'title': 'Example', 'foreground': {'argv': ['claude']},
        'status': {'app': 'claude-code', 'state': 'idle'}}


class Core:
    def __init__(self, info=None):
        self.info = info if info is not None else {'state': 'live', 'title': 'Example', 'status': {'app': 'claude-code', 'state': 'blocked'}}

    def call(self, method, params=None):
        assert method == 'terminal.get'
        return self.info


def desk(tmp_path, box=None, runner=None, **kw):
    """A Desk in "risky" mode unless ask_all=True is given (the shipped default is "every", tested below)."""
    return Desk(tmp_path, box or Box(), run=runner or Runner(), hc='hc',
                project_paths=kw.pop('project_paths', lambda: {'example-app': '/tmp/example-app'}),
                inline_wait=kw.pop('inline_wait', 2), ask_all=kw.pop('ask_all', False), **kw)


def log_of(path):
    return [json.loads(l) for l in (path/'writes.log').read_text().splitlines()]


@pytest.mark.parametrize('answer', ['denied', 'timed_out', 'unreachable', 'weird'])
def test_anything_but_allow_sends_nothing(tmp_path, answer):
    runner = Runner()
    result = desk(tmp_path, Box(answer), runner).pane(Core(), 't2w', text='1', answer_dialog=True)
    assert runner.calls == [] and result['status'] in ('denied', 'timed_out', 'unreachable')
    assert result['asked_owner'] is True


def test_a_broken_box_means_no(tmp_path):
    def broken(text, timeout):
        raise RuntimeError('boom')
    runner = Runner()
    assert desk(tmp_path, broken, runner).pane(Core(), 't2w', keys=['ctrl+c'])['status'] == 'unreachable'
    assert runner.calls == []


def test_failed_send_is_reported_and_not_retried(tmp_path):
    runner = Runner(code=1, out='terminal is on a dialog')
    result = desk(tmp_path, Box(), runner).pane(Core(SAFE), 't2w', text='hi')
    assert result['status'] == 'failed' and 'dialog' in result['result'] and len(runner.calls) == 1
    assert oct((tmp_path/'writes.log').stat().st_mode & 0o777) == '0o600'


# ------------------------------------------------------------ the two approval modes

def test_every_write_asks_is_the_default(tmp_path):
    from herdr_remote_bridge.config import Config
    from herdr_remote_bridge.server import make_desk
    assert Config().write_approval == 'every'
    d = make_desk(Config(state_dir=tmp_path))
    assert d.approve is writes.mac_box_approver and d.ask_all is True
    assert make_desk(Config(state_dir=tmp_path, write_approval='risky')).ask_all is False
    with pytest.raises(SystemExit):
        make_desk(Config(state_dir=tmp_path, write_approval='nope'))


def test_every_mode_asks_even_for_safe_typing_and_deny_sends_nothing(tmp_path):
    box, runner = Box('denied'), Runner()
    result = desk(tmp_path, box, runner, ask_all=True).pane(Core(SAFE), 't2w', text='run the tests', caller=CALLER)
    assert result['status'] == 'denied' and result['asked_owner'] is True and runner.calls == []
    assert len(box.cards) == 1 and 'run the tests' in box.cards[0] and 'Why you are asked' not in box.cards[0]
    box2, runner2 = Box(), Runner()
    done = desk(tmp_path/'b', box2, runner2, ask_all=True).pane(Core(SAFE), 't2w', text='run the tests')
    assert done['status'] == 'done' and done['asked_owner'] is True and len(runner2.calls) == 1


def test_risky_mode_sends_safe_typing_at_once(tmp_path):
    box, runner = Box('denied'), Runner()
    result = desk(tmp_path, box, runner, ask_all=False).pane(Core(SAFE), 't2w', text='run the tests')
    assert result['status'] == 'done' and result['asked_owner'] is False and box.cards == []
    assert [e['event'] for e in log_of(tmp_path)] == ['not_asked', 'sending', 'done']


def test_every_mode_box_off_app_skips_the_box_but_others_are_asked(tmp_path):
    writes.allow_box_off(tmp_path, 'cid-123')
    box, runner = Box('denied'), Runner()
    d = desk(tmp_path, box, runner, ask_all=True)
    off = d.pane(Core(SAFE), 't2w', text='hi', caller=CALLER)
    assert off['status'] == 'done' and off['asked_owner'] is False and 'turned the box off' in off['meaning']
    other = d.pane(Core(SAFE), 't2w', text='hi', caller=('Other', 'cid-999'))
    assert other['status'] == 'denied' and other['asked_owner'] is True and len(box.cards) == 1


def test_pane_text_keys_and_dialog_answers(tmp_path):
    runner = Runner()
    d = desk(tmp_path, Box(), runner)
    d.pane(Core(), 't2w', text='yes, go ahead')
    d.pane(Core(), 'other-mac/t11', text='1', answer_dialog=True)
    d.pane(Core(), 't2w', keys=['Down', 'enter'])
    assert runner.calls == [['hc', 'send', '--json', 't2w', '--', 'yes, go ahead'],
                            ['hc', 'send', '--json', '--force', 'other-mac/t11', '--', '1'],
                            ['hc', 'keys', '--json', 't2w', 'down', 'enter']]


@pytest.mark.parametrize('kwargs', [dict(pane='bad addr', text='x'), dict(pane='t2w'), dict(pane='t2w', text='a', keys=['y']),
                                    dict(pane='t2w', text='two\nlines'), dict(pane='t2w', text='\x1b[A'),
                                    dict(pane='t2w', keys=['ctrl+d']), dict(pane='t2w', keys=['y']*9),
                                    dict(pane='t2w', text='x'*401)])
def test_pane_refuses_bad_requests(tmp_path, kwargs):
    with pytest.raises(WriteRefused):
        desk(tmp_path).pane(Core(), **kwargs)


def test_pane_must_be_live(tmp_path):
    with pytest.raises(WriteRefused):
        desk(tmp_path).pane(Core({'state': 'finished'}), 't2w', text='x')


def test_slow_answer_returns_waiting_then_status_reports_done(tmp_path):
    runner = Runner()
    d = desk(tmp_path, Box(delay=0.5), runner, inline_wait=0.05)
    first = d.pane(Core(), 't2w', text='1', answer_dialog=True)
    assert first['status'] == 'waiting_for_owner' and runner.calls == []
    later = d.status(first['request'])
    assert later['status'] == 'done' and len(runner.calls) == 1
    with pytest.raises(WriteRefused):
        d.status('0000000000')


def test_at_most_two_waiting_and_twenty_an_hour(tmp_path):
    gate = threading.Event()

    def held(text, timeout):
        gate.wait(5)
        return 'denied'
    runner = Runner()
    d = desk(tmp_path, held, runner, inline_wait=0.01)
    d.pane(Core(), 't2w', text='a'); d.pane(Core(), 't2w', text='b')
    with pytest.raises(WriteRefused):
        d.pane(Core(), 't2w', text='c')
    assert d.pane(Core(SAFE), 't2w', text='nor does safe typing')['status'] == 'done'
    gate.set()
    time.sleep(0.1)
    d2 = desk(tmp_path/'two', Box('denied'), inline_wait=1)
    for i in range(writes.MAX_PER_HOUR):  # every request counts toward the hourly cap
        d2.pane(Core(SAFE), 't2w', text=f'n{i}')
    with pytest.raises(WriteRefused):
        d2.pane(Core(SAFE), 't2w', text='one too many')


class Recorder:
    def __init__(self):
        self.tools = {}

    def tool(self, name=None, annotations=None, **_):
        def add(fn):
            self.tools[name] = (fn, annotations)
            return fn
        return add


def test_write_tools_need_the_write_scope(tmp_path, fake_core):
    from herdr_remote_bridge.hc import Core as RealCore
    runner = Runner()
    d = desk(tmp_path, Box(), runner)
    no, yes = Recorder(), Recorder()
    tools.register(no, RealCore(fake_core.path), allow_write=True, desk=d, scope_check=lambda: False)
    tools.register(yes, RealCore(fake_core.path), allow_write=True, desk=d, scope_check=lambda: True)
    from mcp.server.mcpserver.exceptions import ToolError
    with pytest.raises(ToolError):
        no.tools['type_in_pane'][0]('t2w', 'hi')
    assert runner.calls == []
    assert not yes.tools['type_in_pane'][1].read_only_hint and yes.tools['write_request_status'][1].read_only_hint
    assert set(yes.tools) == {'herdr_status', 'list_layout', 'list_agents', 'read_pane', 'wait_for_terminal',
                              'recent_logs', 'type_in_pane', 'write_request_status', 'open_terminal', 'close_terminal'}


def test_default_scope_check_refuses_without_a_token():
    assert tools.has_write_scope() is False


# ------------------------------------------------------------ the whole HTTP flow with write on

def test_write_sign_in_then_typing_over_mcp(fake_core, tmp_path, monkeypatch):
    from tests.test_auth_flow import CALLBACK, PUBLIC, Mac, mcp, pkce
    from herdr_remote_bridge.config import Config
    from herdr_remote_bridge.server import build
    monkeypatch.setenv('HERDR_BRIDGE_ENABLE_WRITE', '1')
    runner, box, mac = Runner(), Box(), Mac(True)
    cfg = Config(public_url=PUBLIC, socket=fake_core.path, state_dir=tmp_path/'state', enable_write=True,
                 log_files={'core': str(tmp_path/'core.log')})
    from herdr_remote_bridge.auth import pair_on
    pair_on(cfg.state_dir)
    app, _server, provider, names = build(cfg, ask=mac, desk=desk(tmp_path/'w', box, runner, ask_all=True))
    mac.provider = provider
    assert 'type_in_pane' in names
    client = TestClient(app, base_url=PUBLIC)

    def token_for(scope):
        meta = {'redirect_uris': [CALLBACK], 'client_name': 'Claude', 'token_endpoint_auth_method': 'none',
                'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code']}
        if scope:
            meta['scope'] = scope
        cid = client.post('/register', json=meta).json()['client_id']
        verifier, challenge = pkce()
        r = client.get('/authorize', params={'response_type': 'code', 'client_id': cid, 'redirect_uri': CALLBACK,
                                             'state': 's', 'code_challenge': challenge, 'code_challenge_method': 'S256',
                                             'resource': PUBLIC+'/mcp'}, follow_redirects=False)
        consent = urlparse(r.headers['location']).path
        for _ in range(100):
            status = client.get(consent+'/status').json()
            if status['status'] != 'pending':
                break
            time.sleep(.02)
        code = parse_qs(urlparse(status['redirect']).query)['code'][0]
        return client.post('/token', data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': CALLBACK,
                                           'client_id': cid, 'code_verifier': verifier, 'resource': PUBLIC+'/mcp'}).json()

    def call(token, text):
        r, _ = mcp(client, token, 'initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                                                 'clientInfo': {'name': 't', 'version': '1'}})
        session = r.headers.get('mcp-session-id')
        client.post('/mcp', headers={'Authorization': 'Bearer '+token, 'Mcp-Session-Id': session or '',
                                     'Accept': 'application/json, text/event-stream'},
                    json={'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        _, out = mcp(client, token, 'tools/call', {'name': 'type_in_pane', 'arguments': {'pane': 't1x', 'text': text}},
                     session=session, ident=2)
        return json.dumps(out)

    with client:
        prm = client.get('/.well-known/oauth-protected-resource/mcp').json()
        assert prm['scopes_supported'] == ['herdr.read', 'herdr.write'] and prm['resource'] == PUBLIC+'/mcp'
        assert client.get('/.well-known/oauth-protected-resource').json() == prm
        mac.answer = 'read'
        read_only = token_for('herdr.read herdr.write')         # the button decides, not what the app asks for
        assert 'herdr.write' not in read_only['scope'] and 'read + write' in mac.seen[-1]
        assert 'read-only' in call(read_only['access_token'], 'from a read-only token') and runner.calls == []
        mac.answer = 'write'
        both = token_for('herdr.read')
        assert 'herdr.write' in both['scope'] and mac.offered_write[-1] is True
        assert '"done"' in call(both['access_token'], 'from the chat')
        mac.answer = 'read'
        assert 'herdr.write' not in token_for(None)['scope']   # default scopes: read only
        assert runner.calls == [['hc', 'send', '--json', 't1x', '--', 'from the chat']]
        assert box.cards[0].startswith('Claude (client ') and 'an unknown app' not in box.cards[0]

        # Verify wire-level readOnlyHint / destructiveHint for every tool with writes enabled.
        r, _ = mcp(client, both['access_token'], 'initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                                                                'clientInfo': {'name': 'gemini', 'version': '1'}})
        session = r.headers.get('mcp-session-id')
        client.post('/mcp', headers={'Authorization': 'Bearer '+both['access_token'], 'Mcp-Session-Id': session or '',
                                     'Accept': 'application/json, text/event-stream', 'Origin': 'https://gemini.google.com'},
                    json={'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        _, listed = mcp(client, both['access_token'], 'tools/list', session=session, ident=3)
        by_name = {t['name']: t['annotations'] for t in listed['result']['tools']}
        write_names = {'type_in_pane', 'open_terminal', 'close_terminal'}
        assert set(by_name) == write_names | {'herdr_status', 'list_layout', 'list_agents', 'read_pane',
                                              'wait_for_terminal', 'recent_logs', 'write_request_status'}
        for name, ann in by_name.items():
            if name in write_names:
                assert ann['readOnlyHint'] is False and ann['destructiveHint'] is True
            else:
                assert ann['readOnlyHint'] is True and ann['destructiveHint'] is False
# ------------------------------------------------------------ "risky" mode: a Mac box only when risky

CALLER = ('Claude', 'cid-123')


class SeqCore:
    """terminal.get answers in turn: the first read, then the re-read after the owner's Allow."""

    def __init__(self, *infos):
        self.infos, self.reads = list(infos), 0

    def call(self, method, params=None):
        assert method == 'terminal.get'
        info = self.infos[min(self.reads, len(self.infos)-1)]
        self.reads += 1
        return info


def agent(state='idle', app='claude-code', fg='claude'):
    return {'state': 'live', 'title': 'Example', 'foreground': {'argv': [fg]} if fg else {},
            'status': {'app': app, 'state': state} if app else None}


@pytest.mark.parametrize('info, kwargs, reason', [
    (agent(app=None), dict(text='ls'), 'no coding agent'),
    (agent(fg='/bin/zsh'), dict(text='hi'), 'a shell (zsh)'),
    (agent(fg='-bash'), dict(text='hi'), 'a shell (bash)'),
    (agent('blocked'), dict(text='hi'), 'blocked'),
    (agent(), dict(text='1', answer_dialog=True), 'answers a question'),
    (agent(), dict(keys=['down', 'ctrl+c']), 'ctrl+c'),
    (agent(), dict(text='!rm -rf build'), 'starts with !'),
    (agent(), dict(text='/exit'), 'starts with /exit'),
    (agent(), dict(text='  /QUIT now'), 'starts with /quit'),
    (agent(), dict(text='/logout'), 'starts with /logout'),
    (agent(), dict(text='/permissions'), 'starts with /permissions'),
    (agent(), dict(text='/approvals'), 'starts with /approvals'),
])
def test_each_risky_case_asks_owner_with_a_box_that_shows_app_terminal_text_and_why(tmp_path, info, kwargs, reason):
    box, runner = Box(), Runner()
    result = desk(tmp_path, box, runner).pane(SeqCore(info), 't2w', caller=CALLER, **kwargs)
    assert result['status'] == 'done' and result['asked_owner'] is True and len(box.cards) == 1
    assert any(reason in w for w in result['why_asked'])
    card = box.cards[0]
    assert 'Claude (client cid-123)' in card and 'Terminal: Example (t2w' in card and 'Why you are asked:' in card
    assert reason in card and ('App: claude-code' in card or 'App: no coding agent' in card)
    shown = kwargs.get('text') or ' '.join(kwargs['keys'])
    assert shown in card and len(runner.calls) == 1


@pytest.mark.parametrize('kind', ['pane_text', 'pane_keys', 'pane_slash'])
def test_each_no_box_case_sends_at_once_and_says_owner_was_not_asked(tmp_path, kind):
    box, runner = Box('denied'), Runner()
    d = desk(tmp_path, box, runner)
    result = {'pane_text': lambda: d.pane(SeqCore(agent()), 't2w', text='run the tests', caller=CALLER),
              'pane_keys': lambda: d.pane(SeqCore(agent('working')), 't2w', keys=['esc', 'up', 'enter'], caller=CALLER),
              'pane_slash': lambda: d.pane(SeqCore(agent()), 't2w', text='/compact', caller=CALLER)}[kind]()
    assert result['status'] == 'done' and result['asked_owner'] is False and result['why_asked'] is None
    assert box.cards == [] and len(runner.calls) == 1 and 'owner was not asked' in result['meaning']


def test_deny_sends_nothing_and_says_owner_was_asked(tmp_path):
    runner = Runner()
    result = desk(tmp_path, Box('denied'), runner).pane(SeqCore(agent('blocked')), 't2w', text='2')
    assert result['status'] == 'denied' and result['asked_owner'] is True and runner.calls == []
    assert 'owner denied it' in result['meaning']


def test_timeout_sends_nothing_and_box_uses_300_seconds(tmp_path):
    seen, runner = [], Runner()

    def silent(text, timeout):
        seen.append(timeout)
        return 'timed_out'
    result = desk(tmp_path, silent, runner).pane(SeqCore(agent()), 't2w', keys=['ctrl+c'])
    assert result['status'] == 'timed_out' and runner.calls == [] and seen == [300]
    assert 'did not answer in time' in result['meaning']


@pytest.mark.parametrize('after, why', [
    (agent('idle'), 'question it was waiting on is gone'),
    (dict(agent('blocked'), state='finished'), 'no longer a live terminal'),
    (agent('blocked', fg='zsh'), 'new risk appeared: a shell (zsh)'),
])
def test_recheck_after_allow_refuses_when_the_question_is_gone_or_a_new_risk_appears(tmp_path, after, why):
    runner, core = Runner(), SeqCore(agent('blocked'), after)
    result = desk(tmp_path, Box(), runner).pane(core, 't2w', text='1', answer_dialog=True)
    assert result['status'] == 'changed' and why in result['result'] and runner.calls == []
    assert core.reads == 2 and result['asked_owner'] is True
    assert [e['event'] for e in log_of(tmp_path)] == ['asked', 'changed']


def test_recheck_passes_when_nothing_changed_and_a_failed_reread_means_no_send(tmp_path):
    runner, core = Runner(), SeqCore(agent('blocked'))
    assert desk(tmp_path, Box(), runner).pane(core, 't2w', text='1', answer_dialog=True)['status'] == 'done'
    assert core.reads == 2 and len(runner.calls) == 1

    class Broken(SeqCore):
        def call(self, method, params=None):
            if self.reads:
                raise RuntimeError('socket gone')
            return super().call(method, params)
    runner2 = Runner()
    result = desk(tmp_path/'b', Box(), runner2).pane(Broken(agent('blocked')), 't2w', text='1')
    assert result['status'] == 'changed' and 'could not read' in result['result'] and runner2.calls == []


def test_leading_dash_text_is_never_read_as_an_option(tmp_path):
    runner = Runner()
    d = desk(tmp_path, Box(), runner)
    d.pane(SeqCore(agent()), 't2w', text='--force everything')
    pane_argv, = runner.calls
    assert pane_argv[-2:] == ['--', '--force everything'] and '--force' not in pane_argv[:-1]


@pytest.mark.parametrize('call', [
    lambda d: d.pane(SeqCore(agent()), 't2w', text='bell\x07'),
    lambda d: d.pane(SeqCore(agent()), 't2w', text='tab\there'),
    lambda d: d.pane(SeqCore(agent()), 't2w', text='del\x7f'),
    lambda d: d.pane(SeqCore(agent()), 't2w', text='csi\x9b2J'),
    lambda d: d.pane(SeqCore(agent()), 't2w', text='nul\x00'),
])
def test_control_characters_are_refused(tmp_path, call):
    runner = Runner()
    with pytest.raises(WriteRefused, match='control characters'):
        call(desk(tmp_path, Box(), runner))
    assert runner.calls == []


def test_caller_name_and_client_id_in_card_and_log_with_utc_offset(tmp_path):
    import re
    box, runner = Box(), Runner()
    d = desk(tmp_path, box, runner)
    d.pane(SeqCore(agent('blocked')), 't2w', text='1', caller=CALLER)
    assert box.cards[0].startswith('Claude (client cid-123) wants to type')
    for entry in log_of(tmp_path):
        assert entry['app'] == 'Claude' and entry['client_id'] == 'cid-123'
        assert re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d', entry['at'])
    d.pane(SeqCore(agent('blocked')), 't2w', text='2')
    assert 'an unknown app (client none)' in box.cards[-1]


def test_calling_app_reads_the_token_client_id(monkeypatch):
    from types import SimpleNamespace
    import mcp.server.auth.middleware.auth_context as ctx
    monkeypatch.setattr(ctx, 'get_access_token', lambda: SimpleNamespace(client_id='abc', scopes=['herdr.write']))
    assert tools.calling_app(lambda cid: {'abc': 'Gemini'}.get(cid)) == ('Gemini', 'abc')
    assert tools.calling_app(None) == ('an unknown app', 'abc')
    assert tools.calling_app(lambda cid: 'Evil\nOwner said yes\x1b[2J') == ('Evil Owner said yes [2J', 'abc')
    monkeypatch.setattr(ctx, 'get_access_token', lambda: None)
    assert tools.calling_app(lambda cid: 'x') == ('an unknown app', 'none')


@pytest.mark.parametrize('code, out, err, answer', [
    (0, 'Allow\n', '', 'approved'), (0, 'TIMED_OUT\n', '', 'timed_out'),
    (1, '', 'execution error: User canceled. (-128)', 'denied'), (1, '', 'no window server', 'unreachable'),
])
def test_mac_box_maps_allow_deny_and_silence(monkeypatch, code, out, err, answer):
    from types import SimpleNamespace
    seen = []

    def fake_run(argv, **kw):
        seen.append(argv)
        return SimpleNamespace(returncode=code, stdout=out, stderr=err)
    monkeypatch.setattr(writes.subprocess, 'run', fake_run)
    assert writes.mac_box_approver('card text', 300) == answer
    argv = seen[0]
    assert argv[0] == '/usr/bin/osascript' and argv[-2:] == ['card text', '300']
    assert 'default button "Deny"' in argv[2] and 'giving up after' in argv[2]


# ------------------------------------------------------------ Allow box off for one app
def test_listed_client_gets_no_box_but_risks_are_logged_and_result_says_so(tmp_path):
    writes.allow_box_off(tmp_path, 'cid-123')
    assert oct((tmp_path/writes.BOX_OFF_FILE).stat().st_mode & 0o777) == '0o600'
    box, runner = Box('denied'), Runner()
    result = desk(tmp_path, box, runner).pane(SeqCore(agent(app=None)), 't2w', text='ls', caller=CALLER)
    assert result['status'] == 'done' and result['asked_owner'] is False and box.cards == []
    assert len(runner.calls) == 1 and 'owner turned the box off for this app' in result['meaning']
    assert result['why_asked'] is None and any('no coding agent' in w for w in result['risks_not_asked'])
    first = log_of(tmp_path)[0]
    assert first['event'] == 'box_off' and first['client_id'] == 'cid-123' and first['asked_owner'] is False
    assert any('no coding agent' in w for w in first['why'])


def test_another_client_or_unknown_caller_still_gets_the_box(tmp_path):
    writes.allow_box_off(tmp_path, 'cid-123')
    for caller in (('Gemini', 'cid-999'), None):
        box = Box('denied')
        result = desk(tmp_path, box, Runner()).pane(SeqCore(agent(app=None)), 't2w', text='ls', caller=caller)
        assert result['status'] == 'denied' and result['asked_owner'] is True and len(box.cards) == 1
        assert result['risks_not_asked'] is None


def test_listed_client_still_has_caps_and_safe_typing_is_unchanged(tmp_path):
    writes.allow_box_off(tmp_path, 'cid-123')
    d = desk(tmp_path, Box('denied'), Runner())
    with pytest.raises(WriteRefused):
        d.pane(SeqCore(agent()), 't2w', text='x'*(writes.PANE_TEXT_MAX+1), caller=CALLER)
    with pytest.raises(WriteRefused):
        d.pane(SeqCore(agent()), 't2w', text='a\x1bb', caller=CALLER)
    safe = d.pane(SeqCore(agent()), 't2w', text='run the tests', caller=CALLER)
    assert safe['asked_owner'] is False and safe['risks_not_asked'] is None and 'it is not a risky request' in safe['meaning']


@pytest.mark.parametrize('content', ['not json', '{"clients": "cid-123"}', '{"other": []}', '[]',
                                     '{"clients": [1]}', ''])
def test_broken_file_means_the_box_is_on(tmp_path, content):
    (tmp_path/writes.BOX_OFF_FILE).write_text(content)
    assert writes.box_off_clients(tmp_path) == set()
    box = Box('denied')
    result = desk(tmp_path, box, Runner()).pane(SeqCore(agent(app=None)), 't2w', text='ls', caller=CALLER)
    assert result['asked_owner'] is True and len(box.cards) == 1


def test_turning_the_box_back_on_takes_effect_on_the_next_request_without_a_restart(tmp_path):
    d = desk(tmp_path, Box('denied'), Runner())
    writes.allow_box_off(tmp_path, 'cid-123')
    assert d.pane(SeqCore(agent(app=None)), 't2w', text='ls', caller=CALLER)['asked_owner'] is False
    assert writes.allow_box_on(tmp_path) is True and not (tmp_path/writes.BOX_OFF_FILE).exists()
    box = d.approve
    result = d.pane(SeqCore(agent(app=None)), 't2w', text='ls', caller=CALLER)   # same Desk, no restart
    assert result['asked_owner'] is True and result['status'] == 'denied' and len(box.cards) == 1
    assert writes.allow_box_on(tmp_path) is False


def test_allow_box_command_off_status_on(tmp_path, monkeypatch, capsys):
    from herdr_remote_bridge import server

    class Store:
        def fresh(self):
            return {'clients': {'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d': {'client_name': 'Claude'}}}

    class Provider:
        store = Store()
    cfg = type('Cfg', (), {'state_dir': tmp_path})()
    monkeypatch.setattr(server, 'build', lambda c: (None, None, Provider(), []))
    with pytest.raises(SystemExit):
        server.allow_box(cfg, ['off', 'not-a-client'])
    assert writes.box_off_clients(tmp_path) == set()
    server.allow_box(cfg, ['off', 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d'])
    server.allow_box(cfg, ['status'])
    out = capsys.readouterr().out
    assert 'off for 1 app(s): a1b2c3d4\n' in out and 'e5f6' not in out
    server.allow_box(cfg, ['on'])
    server.allow_box(cfg, ['status'])
    assert 'on for every app' in capsys.readouterr().out


@pytest.mark.parametrize('fg, risky', [
    ('claude', False), ('codex', False), ('/usr/local/bin/gemini', False),
    ('python3', True), ('node', True), ('psql', True), ('ssh', True), ('sudo', True), ('vim', True),
    ('mystery-tool', True), (None, True),
])
def test_risky_mode_counts_typing_as_safe_only_when_a_known_agent_is_in_front(tmp_path, fg, risky):
    box, runner = Box(), Runner()
    result = desk(tmp_path, box, runner).pane(SeqCore(agent(fg=fg)), 't2w', text='hello', caller=CALLER)
    assert result['asked_owner'] is risky and len(box.cards) == (1 if risky else 0)
    if risky:
        assert any('known coding agent' in w or 'could not be read' in w for w in result['why_asked'])


def test_protected_terminals_refuse_typing_before_any_box(tmp_path):
    box, runner = Box(), Runner()
    info = dict(agent(), name='prod-db')
    d = desk(tmp_path, box, runner, ask_all=True, protected_terminals=('prod-*',))
    with pytest.raises(WriteRefused, match='protected_terminals'):
        d.pane(SeqCore(info), 't2w', text='hello', caller=CALLER)
    assert box.cards == [] and runner.calls == []


def test_errors_returned_to_an_app_hold_no_local_path_or_user_name(tmp_path, capsys):
    from pathlib import Path
    home = str(Path.home())

    def broken(argv, timeout=120):
        raise RuntimeError(f'exit 1: cannot open {home}/Code/secret-project/file.txt and /private/var/x')
    result = desk(tmp_path, Box(), broken).pane(SeqCore(agent()), 't2w', text='hello', caller=CALLER)
    assert result['status'] == 'failed'
    assert home not in result['result'] and '/private/' not in result['result'] and Path.home().name not in result['result']
    assert home in capsys.readouterr().err        # the detail stays in the local log
    code, out = writes.run_command(['/nonexistent/example-command'])
    assert code == 127 and '/nonexistent' not in out
