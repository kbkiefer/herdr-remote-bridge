"""The whole claude.ai connector flow over HTTP: discovery, registration, approval on the Mac, tokens, tools."""
import base64
import hashlib
import json
import secrets
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from herdr_remote_bridge.auth import pair_off, pair_on, pairing_open
from herdr_remote_bridge.config import Config
from herdr_remote_bridge.server import build

PUBLIC = 'https://herdr.example.test'
CALLBACK = 'https://claude.ai/api/mcp/auth_callback'


class Mac:
    """Stands in for the owner at the box: reads the code off the sign-in page, types it and presses a button.
    answer: read, write or deny (True means read, False deny). code: 'page' types the page's code."""

    def __init__(self, answer=True, code='page'):
        self.answer = {True: 'read', False: 'deny'}.get(answer, answer)
        self.code, self.seen, self.offered_write, self.typed, self.provider = code, [], [], [], None

    async def __call__(self, text, timeout, write):
        self.seen.append(text)
        self.offered_write.append(write)
        typed = self.code
        if typed == 'page':
            typed = next(p['number'] for p in self.provider.pending.values() if p['status'] == 'pending')
        self.typed.append(typed)
        return self.answer, typed


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return verifier, challenge


@pytest.fixture
def make(fake_core, tmp_path):
    def _make(answer=True, pair=True, code='page', write=False):
        mac = Mac(answer, code)
        cfg = Config(public_url=PUBLIC, socket=fake_core.path, state_dir=tmp_path/'state', enable_write=write,
                     log_files={'core': str(tmp_path/'core.log')})
        if pair:
            pair_on(cfg.state_dir)
        app, _server, provider, names = build(cfg, ask=mac)
        mac.provider = provider
        return TestClient(app, base_url=PUBLIC), mac, provider, cfg
    return _make


def register(client, redirect=CALLBACK):
    return client.post('/register', json={'redirect_uris': [redirect], 'client_name': 'Claude',
                                          'token_endpoint_auth_method': 'none',
                                          'grant_types': ['authorization_code', 'refresh_token'],
                                          'response_types': ['code']})


def sign_in(client, client_id, challenge, *, resource=PUBLIC+'/mcp'):
    params = {'response_type': 'code', 'client_id': client_id, 'redirect_uri': CALLBACK, 'state': 'st8',
              'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': 'herdr.read'}
    if resource:
        params['resource'] = resource
    r = client.get('/authorize', params=params, follow_redirects=False)
    assert r.status_code == 302, r.text
    consent = urlparse(r.headers['location'])
    assert consent.netloc == urlparse(PUBLIC).netloc and consent.path.startswith('/consent/')
    page = client.get(consent.path)
    assert page.status_code == 200 and 'Approve on your Mac' in page.text
    assert "frame-ancestors 'none'" in page.headers['content-security-policy']
    for _ in range(50):
        status = client.get(consent.path+'/status').json()
        if status['status'] != 'pending':
            return status, page.text
        time.sleep(.02)
    raise AssertionError('never decided')


def mcp(client, token, method, params=None, session=None, ident=1):
    headers = {'Accept': 'application/json, text/event-stream', 'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer '+token
    if session:
        headers['Mcp-Session-Id'] = session
    body = {'jsonrpc': '2.0', 'id': ident, 'method': method, 'params': params or {}}
    r = client.post('/mcp', headers=headers, json=body)
    if r.status_code != 200:
        return r, None
    text = r.text
    data = json.loads(text) if text.lstrip().startswith('{') else \
        [json.loads(l[5:]) for l in text.splitlines() if l.startswith('data:') and l[5:].strip()][-1]
    return r, data


def test_unauthenticated_calls_get_a_401_that_points_at_discovery(make):
    client, *_ = make()
    with client:
        r = client.post('/mcp', json={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'},
                        headers={'Accept': 'application/json, text/event-stream'})
        assert r.status_code == 401
        assert 'resource_metadata="https://herdr.example.test/.well-known/oauth-protected-resource' in r.headers['www-authenticate']
        prm = client.get('/.well-known/oauth-protected-resource/mcp').json()
        assert prm['resource'] == PUBLIC+'/mcp' and prm['authorization_servers'][0].rstrip('/') == PUBLIC
        asm = client.get('/.well-known/oauth-authorization-server').json()
        assert asm['registration_endpoint'] == PUBLIC+'/register' and 'S256' in asm['code_challenge_methods_supported']
        bad = client.post('/mcp', headers={'Authorization': 'Bearer forged', 'Accept': 'application/json, text/event-stream'},
                          json={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})
        assert bad.status_code == 401


def test_only_claude_callbacks_can_register(make):
    from herdr_remote_bridge.auth import redirect_allowed
    assert not redirect_allowed('https://oauth-redirect.googleusercontent.com/r/a/../b')
    client, *_ = make()
    with client:
        for bad in (
            'https://evil.example/cb',
            'http://oauth-redirect.googleusercontent.com/r/insecure',
            'https://oauth-redirect.googleusercontent.com/r/../../other',
            'https://oauth-redirect.googleusercontent.com/r/abc?x=1',
            'https://oauth-redirect.googleusercontent.com.evil.example/r/abc',
            'https://oauth-redirect.googleusercontent.com/other/abc',
        ):
            assert register(client, bad).status_code == 400
        for good in (
            'http://127.0.0.1:53111/callback',
            CALLBACK,
            'https://claude.com/api/mcp/auth_callback',
            'https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123',
            'https://oauth-redirect-sandbox.googleusercontent.com/r/test-1',
            'https://oauth-redirect-test.googleusercontent.com/a/app-1',
            'https://vertexaisearch.cloud.google.com/oauth-redirect',
        ):
            assert register(client, good).status_code == 201


def test_gemini_dcr_basic_auth_and_origin_headers_with_mac_allow(make):
    client, mac, _provider, _cfg = make(answer=True)
    gemini_cb = 'https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-42'
    with client:
        prm_mcp = client.get('/.well-known/oauth-protected-resource/mcp').json()
        prm_root = client.get('/.well-known/oauth-protected-resource').json()
        assert prm_root == prm_mcp

        reg = client.post('/register', json={
            'redirect_uris': [gemini_cb], 'client_name': 'Gemini',
            'token_endpoint_auth_method': 'client_secret_basic',
            'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code'],
        })
        assert reg.status_code == 201
        info = reg.json()
        cid, csec = info['client_id'], info['client_secret']
        assert csec

        verifier, challenge = pkce()
        r = client.get('/authorize', params={
            'response_type': 'code', 'client_id': cid, 'redirect_uri': gemini_cb, 'state': 'g1',
            'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': 'herdr.read',
            'resource': PUBLIC+'/mcp',
        }, follow_redirects=False)
        assert r.status_code == 302
        consent = urlparse(r.headers['location']).path
        for _ in range(50):
            status = client.get(consent+'/status').json()
            if status['status'] != 'pending':
                break
            time.sleep(.02)
        assert status['status'] == 'approved'
        assert 'oauth-redirect.googleusercontent.com' in mac.seen[-1]
        code = parse_qs(urlparse(status['redirect']).query)['code'][0]

        basic = base64.b64encode(f'{cid}:{csec}'.encode()).decode()
        bad_basic = base64.b64encode(f'{cid}:wrong-secret'.encode()).decode()
        # Wrong secret via Basic auth (no client_id in form) must still be rejected.
        bad = client.post('/token', headers={'Authorization': 'Basic '+bad_basic}, data={
            'grant_type': 'authorization_code', 'code': code, 'redirect_uri': gemini_cb,
            'code_verifier': verifier, 'resource': PUBLIC+'/mcp',
        })
        assert bad.status_code == 401

        # Strict RFC 6749 client_secret_basic: credentials only in Authorization header, no client_id in body.
        tok = client.post('/token', headers={'Authorization': 'Basic '+basic}, data={
            'grant_type': 'authorization_code', 'code': code, 'redirect_uri': gemini_cb,
            'code_verifier': verifier, 'resource': PUBLIC+'/mcp',
        })
        assert tok.status_code == 200, tok.text
        tokens = tok.json()
        assert tokens['token_type'].lower() == 'bearer'

        # Refresh via strict client_secret_basic without client_id in body.
        ref = client.post('/token', headers={'Authorization': 'Basic '+basic}, data={
            'grant_type': 'refresh_token', 'refresh_token': tokens['refresh_token'],
        })
        assert ref.status_code == 200, ref.text
        fresh_token = ref.json()['access_token']

        # Origin header from Gemini is accepted; unknown origin is rejected with 403.
        ok = client.post('/mcp', headers={
            'Authorization': 'Bearer '+fresh_token, 'Accept': 'application/json, text/event-stream',
            'Origin': 'https://gemini.google.com',
        }, json={'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'Gemini', 'version': '1'},
        }})
        assert ok.status_code == 200, ok.text
        blocked = client.post('/mcp', headers={
            'Authorization': 'Bearer '+fresh_token, 'Accept': 'application/json, text/event-stream',
            'Origin': 'https://evil.example',
        }, json={'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'Evil', 'version': '1'},
        }})
        assert blocked.status_code == 403


def test_full_flow_approved_on_the_mac_then_tools_work_and_refresh_rotates(make):
    client, mac, provider, cfg = make(answer=True)
    with client:
        cid = register(client).json()['client_id']
        verifier, challenge = pkce()
        status, page = sign_in(client, cid, challenge)
        assert status['status'] == 'approved'
        number = mac.typed[0]
        assert number[:3] in page and number[3:] in page        # the owner typed the code the page shows
        assert number not in mac.seen[0].replace(' ', '')       # the Mac box never shows it
        assert 'Claude' in mac.seen[0] and 'Sends you back to: claude.ai' in mac.seen[0]
        assert mac.offered_write == [False]                    # no write button while writes are off
        back = urlparse(status['redirect'])
        assert f'{back.scheme}://{back.netloc}{back.path}' == CALLBACK
        q = parse_qs(back.query)
        assert q['state'] == ['st8']
        form = {'grant_type': 'authorization_code', 'code': q['code'][0], 'redirect_uri': CALLBACK,
                'client_id': cid, 'code_verifier': verifier, 'resource': PUBLIC+'/mcp'}
        wrong = client.post('/token', data={**form, 'code_verifier': 'x'*50})
        assert wrong.status_code == 400
        tokens = client.post('/token', data=form).json()
        assert tokens['token_type'].lower() == 'bearer' and tokens['expires_in'] == 3600
        assert client.post('/token', data=form).status_code == 400   # a code works once
        stored = (cfg.state_dir/'auth.json').read_text()
        assert tokens['access_token'] not in stored and tokens['refresh_token'] not in stored
        assert oct((cfg.state_dir/'auth.json').stat().st_mode & 0o777) == '0o600'

        r, init = mcp(client, tokens['access_token'], 'initialize', {
            'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}})
        assert r.status_code == 200, r.text
        session = r.headers.get('mcp-session-id')
        client.post('/mcp', headers={'Authorization': 'Bearer '+tokens['access_token'], 'Mcp-Session-Id': session or '',
                                     'Accept': 'application/json, text/event-stream'},
                    json={'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        _, listed = mcp(client, tokens['access_token'], 'tools/list', session=session, ident=2)
        names = sorted(t['name'] for t in listed['result']['tools'])
        assert names == sorted(['herdr_status', 'list_agents', 'list_layout', 'read_pane', 'recent_logs', 'wait_for_terminal'])
        assert all(t['annotations']['readOnlyHint'] for t in listed['result']['tools'])
        _, called = mcp(client, tokens['access_token'], 'tools/call',
                        {'name': 'read_pane', 'arguments': {'pane': 't1x', 'lines': 3}}, session=session, ident=3)
        text = json.dumps(called)
        assert 'line 499' in text and 'sk-abcdef' not in text

        refreshed = client.post('/token', data={'grant_type': 'refresh_token', 'refresh_token': tokens['refresh_token'],
                                                'client_id': cid}).json()
        assert refreshed['refresh_token'] != tokens['refresh_token']
        again = client.post('/token', data={'grant_type': 'refresh_token', 'refresh_token': tokens['refresh_token'],
                                            'client_id': cid})
        assert again.status_code == 400 and again.json()['error'] == 'invalid_grant'

        assert provider.revoke_all() >= 2
        r, _ = mcp(client, refreshed['access_token'], 'tools/list', session=session, ident=4)
        assert r.status_code == 401


def test_denied_on_the_mac_sends_claude_an_error_and_no_code(make):
    client, *_ = make(answer=False)
    with client:
        cid = register(client).json()['client_id']
        status, _ = sign_in(client, cid, pkce()[1])
        q = parse_qs(urlparse(status['redirect']).query)
        assert status['status'] == 'denied' and q['error'] == ['access_denied'] and 'code' not in q


def test_sign_in_without_a_resource_parameter_still_works(make):
    client, *_ = make()
    with client:
        cid = register(client).json()['client_id']
        status, _ = sign_in(client, cid, pkce()[1], resource=None)
        assert status['status'] == 'approved'


def test_attempts_are_limited(make):
    client, mac, provider, _ = make()

    async def never(text, timeout, write):
        import asyncio
        await asyncio.sleep(60)
        return False
    provider.ask = never
    with client:
        cid = register(client).json()['client_id']
        params = {'response_type': 'code', 'client_id': cid, 'redirect_uri': CALLBACK, 'state': 's',
                  'code_challenge': pkce()[1], 'code_challenge_method': 'S256'}
        first = client.get('/authorize', params=params, follow_redirects=False)
        second = client.get('/authorize', params=params, follow_redirects=False)
        assert first.headers['location'].startswith(PUBLIC+'/consent/')
        assert 'temporarily_unavailable' in second.headers['location']   # one box on the Mac at a time


# ---------------------------------------------------------------- pairing, the code the owner types, the shared store
def authorize(client, cid, challenge, scope='herdr.read'):
    params = {'response_type': 'code', 'client_id': cid, 'redirect_uri': CALLBACK, 'state': 'st8',
              'code_challenge': challenge, 'code_challenge_method': 'S256', 'resource': PUBLIC+'/mcp'}
    if scope:
        params['scope'] = scope
    return client.get('/authorize', params=params, follow_redirects=False)


def tokens_for(client, cid):
    verifier, challenge = pkce()
    status, _ = sign_in(client, cid, challenge)
    code = parse_qs(urlparse(status['redirect']).query)['code'][0]
    return client.post('/token', data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': CALLBACK,
                                       'client_id': cid, 'code_verifier': verifier, 'resource': PUBLIC+'/mcp'}).json()


def test_pairing_off_refuses_register_and_authorize_and_says_how(make):
    client, mac, provider, cfg = make(pair=False)
    with client:
        r = register(client)
        assert r.status_code == 400
        assert 'Pairing is off' in r.json()['error_description'] and 'Pair a new app.command' in r.json()['error_description']
        pair_on(cfg.state_dir)
        cid = register(client).json()['client_id']
        pair_off(cfg.state_dir)
        r = authorize(client, cid, pkce()[1])
        assert r.status_code == 302
        q = parse_qs(urlparse(r.headers['location']).query)
        assert q['error'] == ['access_denied'] and 'herdr_remote_bridge pair' in q['error_description'][0]
        assert mac.seen == []                       # no box on the Mac while pairing is off


def test_pairing_on_then_expired(make, tmp_path):
    client, mac, provider, cfg = make(pair=False)
    pair_on(cfg.state_dir, clock=lambda: time.time()-11*60)     # turned on 11 minutes ago: expired
    assert not pairing_open(cfg.state_dir, time.time())
    with client:
        assert register(client).status_code == 400
        until = pair_on(cfg.state_dir)
        assert 9*60 < until-time.time() <= 10*60
        assert oct((cfg.state_dir/'pairing.json').stat().st_mode & 0o777) == '0o600'
        cid = register(client).json()['client_id']
        assert tokens_for(client, cid)['token_type'].lower() == 'bearer'
        assert pair_off(cfg.state_dir) and not pair_off(cfg.state_dir)
        assert register(client).status_code == 400


def test_pair_and_pair_off_commands(monkeypatch, tmp_path, capsys):
    from herdr_remote_bridge import server
    state = tmp_path/'state'
    monkeypatch.setattr(server.config_module, 'load', lambda: Config(state_dir=state))
    server.main(['pair'])
    assert 'Pairing is on until' in capsys.readouterr().out and pairing_open(state, time.time())
    assert oct((state/'pairing.json').stat().st_mode & 0o777) == '0o600'
    server.main(['pair-off'])
    assert 'Pairing is off.' in capsys.readouterr().out and not pairing_open(state, time.time())
    command = Path(__file__).resolve().parents[1]/'Pair a new app.command'
    assert command.exists() and command.stat().st_mode & 0o111 and 'herdr_remote_bridge pair' in command.read_text()


@pytest.mark.parametrize('answer, code', [('read', 'wrong!'), ('read', ''), ('write', 'abc'), ('read', '1234567'), ('read', '\u0661\u0662\u0663\u0664\u0665\u0666'),
                                          ('deny', 'page')])
def test_wrong_or_empty_code_or_deny_means_no(make, monkeypatch, answer, code):
    monkeypatch.setenv('HERDR_BRIDGE_ENABLE_WRITE', '1')
    client, mac, provider, cfg = make(answer=answer, code=code, write=True)
    with client:
        cid = register(client).json()['client_id']
        status, _ = sign_in(client, cid, pkce()[1])
        q = parse_qs(urlparse(status['redirect']).query)
        assert status['status'] == 'denied' and q['error'] == ['access_denied'] and 'code' not in q


def test_timeout_means_no(make):
    client, mac, provider, cfg = make()

    async def silent(text, timeout, write):
        return 'deny', ''      # what ask_on_mac returns when the box gives up
    provider.ask = silent
    with client:
        cid = register(client).json()['client_id']
        status, _ = sign_in(client, cid, pkce()[1])
        assert status['status'] == 'denied'


@pytest.mark.parametrize('answer, write, expect', [
    ('read', True, ['herdr.read']),
    ('write', True, ['herdr.read', 'herdr.write']),
    ('read', False, ['herdr.read']),
    ('write', False, None),                  # no write button while writes are off: never grants write
])
def test_each_button_sets_the_scopes(make, monkeypatch, answer, write, expect):
    if write:
        monkeypatch.setenv('HERDR_BRIDGE_ENABLE_WRITE', '1')
    client, mac, provider, cfg = make(answer=answer, write=write)
    with client:
        cid = register(client).json()['client_id']
        assert client.get('/.well-known/oauth-authorization-server').status_code == 200
        if expect is None:
            status, _ = sign_in(client, cid, pkce()[1])
            assert status['status'] == 'denied'
            return
        tokens = tokens_for(client, cid)
        assert sorted(tokens['scope'].split()) == expect
        assert mac.offered_write == [write]


def test_ask_on_mac_reads_button_and_code(monkeypatch):
    import asyncio
    from herdr_remote_bridge import auth
    seen = {}

    class Proc:
        def __init__(self, code, out):
            self.returncode, self.out = code, out

        async def communicate(self):
            return self.out.encode(), b''

    def fake(code, out):
        async def exec_(*argv, **kw):
            seen['script'] = argv[2]
            return Proc(code, out)
        return exec_
    for (code, out), want in [((0, 'Allow read-only\n123 456\n'), ('read', '123 456')),
                              ((0, 'Allow read + write\n123456\n'), ('write', '123456')),
                              ((0, 'TIMED_OUT\n'), ('deny', '')),
                              ((1, ''), ('deny', ''))]:
        monkeypatch.setattr(asyncio, 'create_subprocess_exec', fake(code, out))
        assert asyncio.run(auth.ask_on_mac('text', 120, True)) == want
    assert 'default answer ""' in seen['script'] and 'default button "Deny"' in seen['script']
    assert '"Allow read + write"' in seen['script']
    asyncio.run(auth.ask_on_mac('text', 120, False))
    assert '"Allow read + write"' not in seen['script'] and '"Allow read-only"' in seen['script']


def test_revoke_all_from_a_second_process_works_live_and_is_not_undone(make):
    import os
    import subprocess
    import sys
    client, mac, provider, cfg = make()
    with client:
        cid = register(client).json()['client_id']
        tokens = tokens_for(client, cid)
        r, _ = mcp(client, tokens['access_token'], 'initialize', {
            'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}})
        assert r.status_code == 200
        env = {**os.environ, 'HERDR_BRIDGE_STATE': str(cfg.state_dir)}
        done = subprocess.run([sys.executable, '-m', 'herdr_remote_bridge', 'revoke-all'], cwd=Path(__file__).resolve().parents[1],
                              env=env, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0 and 'revoked 2 tokens' in done.stdout, done.stderr
        r, _ = mcp(client, tokens['access_token'], 'initialize', {
            'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}})
        assert r.status_code == 401                                     # the running service sees it at once
        again = client.post('/token', data={'grant_type': 'refresh_token', 'refresh_token': tokens['refresh_token'],
                                            'client_id': cid})
        assert again.status_code == 400
        register(client)                                                # the service saves the file again
        stored = json.loads((cfg.state_dir/'auth.json').read_text())
        assert stored['access'] == {} and stored['refresh'] == {}       # and does not bring the tokens back
        assert cid in stored['clients']


def test_refresh_works_with_pairing_off(make):
    client, mac, provider, cfg = make()
    with client:
        cid = register(client).json()['client_id']
        tokens = tokens_for(client, cid)
        pair_off(cfg.state_dir)
        fresh = client.post('/token', data={'grant_type': 'refresh_token', 'refresh_token': tokens['refresh_token'],
                                            'client_id': cid})
        assert fresh.status_code == 200, fresh.text
        r, _ = mcp(client, fresh.json()['access_token'], 'initialize', {
            'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}})
        assert r.status_code == 200


@pytest.mark.parametrize('issued_for, works', [(PUBLIC+'/mcp', True), (None, False), ('https://old.example.test/mcp', False)])
def test_auth_json_sign_ins_work_only_for_the_address_they_were_issued_for(fake_core, tmp_path, issued_for, works):
    """An auth.json without a lock or pairing file keeps its clients. Its sign-ins work only when they were issued
    for this public_url: a changed address (or none recorded) means the app signs in again."""
    state = tmp_path/'state'
    state.mkdir()
    refresh, access = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
    later = time.time()+3600
    old = {'clients': {'old-client': {'client_id': 'old-client', 'client_name': 'Claude', 'redirect_uris': [CALLBACK],
                                      'token_endpoint_auth_method': 'none', 'scope': 'herdr.read herdr.write',
                                      'grant_types': ['authorization_code', 'refresh_token'],
                                      'response_types': ['code'], 'client_id_issued_at': 1762800000}},
           'access': {hashlib.sha256(access.encode()).hexdigest(): {'client_id': 'old-client', 'scopes': ['herdr.read'],
                                                                    'expires_at': later}},
           'refresh': {hashlib.sha256(refresh.encode()).hexdigest(): {'client_id': 'old-client', 'scopes': ['herdr.read'],
                                                                      'expires_at': later+86400}}}
    if issued_for:
        for kind in ('access', 'refresh'):
            for record in old[kind].values():
                record['resource'] = issued_for
    (state/'auth.json').write_text(json.dumps(old))
    cfg = Config(public_url=PUBLIC, socket=fake_core.path, state_dir=state, log_files={'core': str(tmp_path/'core.log')})
    app, _server, provider, _names = build(cfg, ask=Mac())
    client = TestClient(app, base_url=PUBLIC)
    with client:
        r, _ = mcp(client, access, 'initialize', {
            'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}})
        assert r.status_code == (200 if works else 401)
        fresh = client.post('/token', data={'grant_type': 'refresh_token', 'refresh_token': refresh,
                                            'client_id': 'old-client'})
        assert (fresh.status_code == 200) is works, fresh.text
        stored = json.loads((state/'auth.json').read_text())
        assert stored['clients'] == old['clients'] and len(stored['refresh']) == 1


@pytest.mark.parametrize('raw, shown', [
    ('Claude\nAllow read + write', 'Claude Allow read + write'),
    ('  Cla​ude ‮etirw‬  ', 'Cla ude etirw'),
    ('x'*200, 'x'*60),
])
def test_app_names_are_cleaned_capped_and_quoted_in_the_box(make, raw, shown):
    from herdr_remote_bridge.auth import clean_app_name
    assert clean_app_name(raw) == shown
    client, mac, provider, _cfg = make()
    with client:
        r = client.post('/register', json={'redirect_uris': [CALLBACK], 'client_name': raw,
                                           'token_endpoint_auth_method': 'none'})
        assert r.status_code == 201, r.text
        cid = r.json()['client_id']
        assert provider.client_name(cid) == shown
        _verifier, challenge = pkce()
        sign_in(client, cid, challenge)
    assert any(f'An app named "{shown}"' in text for text in mac.seen)


@pytest.mark.parametrize('raw', ['', '   ', '\n\t', '​‮'])
def test_an_app_name_that_is_empty_after_cleaning_is_refused(make, raw):
    client, _mac, _provider, _cfg = make()
    with client:
        r = client.post('/register', json={'redirect_uris': [CALLBACK], 'client_name': raw,
                                           'token_endpoint_auth_method': 'none'})
    assert r.status_code == 400


def test_revoke_all_also_brings_the_allow_box_back_for_every_app(make):
    from herdr_remote_bridge.writes import allow_box_off, box_off_clients
    _client, _mac, provider, cfg = make()
    allow_box_off(cfg.state_dir, 'some-client')
    assert box_off_clients(cfg.state_dir) == {'some-client'}
    provider.revoke_all()
    assert box_off_clients(cfg.state_dir) == set()


def test_turning_writes_off_drops_write_permission_from_existing_tokens_for_good(make):
    _client, _mac, provider, cfg = make()
    provider._issue('cid-1', ['herdr.read', 'herdr.write'])
    assert provider.drop_write_scopes() == 2
    stored = json.loads((cfg.state_dir/'auth.json').read_text())
    assert all(r['scopes'] == ['herdr.read'] for kind in ('access', 'refresh') for r in stored[kind].values())
    provider.write_allowed = True          # turning writes back on does not bring the scope back
    assert all('herdr.write' not in r['scopes'] for r in json.loads((cfg.state_dir/'auth.json').read_text())['access'].values())
    assert provider.drop_write_scopes() == 0
