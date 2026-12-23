"""OAuth 2.1 sign-in for Claude and Gemini custom apps, approved on the owner's Mac.

The MCP SDK serves discovery, registration (DCR), /authorize, /token (with PKCE S256 checks) and the 401
challenge. This provider decides who gets a token:
- /register and /authorize are refused unless pairing is on (`python -m herdr_remote_bridge pair`, or double-click
  "Pair a new app.command"): a 0600 file in the state dir that opens pairing for 10 minutes. Tokens and
  refresh never need it.
- every new connection opens a box on this Mac's screen naming the app and where it sends you back. The box
  never shows the code: the owner types the 6 digits the sign-in page shows. Buttons: Deny (default), Allow
  read-only, Allow read + write (only when write tools are on); the button sets the scopes. A wrong or empty
  code, Deny or silence means no.

Stored on disk (0600) are client registrations and SHA-256 hashes of tokens, never the tokens themselves.
Access tokens last one hour; refresh tokens 30 days and change on every use. The file is re-read whenever it
changed on disk, and every change happens under an fcntl lock (reload, change, save), so `revoke-all` from
another process takes effect at once and is never undone by the running service.
"""
from __future__ import annotations

import asyncio
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path
from urllib.parse import urlparse

from mcp.server.auth.provider import (AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError,
                                      RefreshToken, RegistrationError, TokenError, construct_redirect_uri)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

SCOPE = 'herdr.read'
WRITE_SCOPE = 'herdr.write'  # same value as writes.WRITE_SCOPE
ACCESS_TTL = 3600
REFRESH_TTL = 30*24*3600
CODE_TTL = 300
MAX_CLIENTS = 50
MAX_ASKS_PER_HOUR = 6
MAX_REGISTRATIONS_PER_HOUR = 20
PAIR_FILE = 'pairing.json'
PAIR_MINUTES = 10
PAIRING_OFF = ('Pairing is off on the owner\'s Mac. To connect a new app, double-click "Pair a new app.command" '
               '(or run: python -m herdr_remote_bridge pair), then press Connect again within 10 minutes.')
HOSTED_CALLBACKS = {
    'https://claude.ai/api/mcp/auth_callback',
    'https://claude.com/api/mcp/auth_callback',
    'https://vertexaisearch.cloud.google.com/oauth-redirect',
}
GOOGLE_CALLBACK = re.compile(
    r'^https://oauth-redirect(?:-(?:sandbox|test))?\.googleusercontent\.com/(?:r|a)/[A-Za-z0-9._:~-]+(?:/[A-Za-z0-9._:~-]+)*$'
)
LOOPBACK = re.compile(r'^http://(?:localhost|127\.0\.0\.1)(?::\d{1,5})?/callback$')


NAME_MAX = 60
# Line breaks, control characters, and invisible or text-direction characters (zero-width, bidi overrides, BOM).
HIDDEN = re.compile('[\x00-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]')


def clean_app_name(name) -> str:
    """An app's self-chosen name, made safe to show in the Mac box: hidden characters removed, spaces collapsed,
    at most 60 characters. Empty means refuse."""
    import unicodedata
    text = HIDDEN.sub(' ', str(name or ''))
    text = ''.join(' ' if unicodedata.category(c) in ('Cc', 'Cf', 'Zl', 'Zp') else c for c in text)
    return ' '.join(text.split())[:NAME_MAX].strip()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def redirect_allowed(uri: str) -> bool:
    if uri in HOSTED_CALLBACKS or LOOPBACK.match(uri):
        return True
    if GOOGLE_CALLBACK.match(uri):
        return '..' not in urlparse(uri).path.split('/')
    return False


# -- pairing: a small 0600 file that says until when /register and /authorize are open
def pair_on(state_dir: Path, minutes: int = PAIR_MINUTES, clock=time.time) -> float:
    until = clock()+minutes*60
    path = Path(state_dir)/PAIR_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump({'until': until}, handle)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return until


def pair_off(state_dir: Path) -> bool:
    try:
        (Path(state_dir)/PAIR_FILE).unlink()
        return True
    except FileNotFoundError:
        return False


def pairing_open(state_dir: Path, now: float) -> bool:
    try:
        return float(json.loads((Path(state_dir)/PAIR_FILE).read_text())['until']) > now
    except (OSError, ValueError, KeyError, TypeError):
        return False


BUTTONS = {'Deny': 'deny', 'Allow read-only': 'read', 'Allow read + write': 'write'}


async def ask_on_mac(text: str, timeout: int, write: bool) -> tuple[str, str]:
    """Box on this Mac's screen with a field for the code. Returns (choice, typed code); choice is deny, read or
    write. Deny is the default and cancel button; no answer within `timeout` means deny."""
    buttons = '{"Deny", "Allow read-only", "Allow read + write"}' if write else '{"Deny", "Allow read-only"}'
    script = ('on run argv\n'
              'set answer to display dialog (item 1 of argv) default answer "" with title "Remote Bridge for Herdr" '
              f'buttons {buttons} default button "Deny" cancel button "Deny" with icon caution '
              'giving up after (item 2 of argv as integer)\n'
              'if gave up of answer then return "TIMED_OUT"\n'
              'return (button returned of answer) & linefeed & (text returned of answer)\n'
              'end run')
    proc = await asyncio.create_subprocess_exec('/usr/bin/osascript', '-e', script, text, str(timeout),
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await proc.communicate()
    if proc.returncode != 0:
        return 'deny', ''
    button, _, typed = out.decode().rstrip('\n').partition('\n')
    return BUTTONS.get(button, 'deny'), typed


class Store:
    """Small JSON file, written atomically with mode 0600. Shared with other processes (revoke-all): `fresh()`
    re-reads it when it changed on disk; `change()` holds an fcntl lock around reload, change and save."""

    def __init__(self, path: Path):
        self.path = path
        self.lock_path = path.with_name(path.name+'.lock')
        self.data, self.stamp = {}, None
        self._load()

    def _stat(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    def _load(self):
        stamp = self._stat()
        data = json.loads(self.path.read_text()) if stamp else {}
        for key in ('clients', 'access', 'refresh'):
            data.setdefault(key, {})
        self.data, self.stamp = data, stamp

    @contextlib.contextmanager
    def _locked(self, kind):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, kind)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def fresh(self) -> dict:
        """The data, re-read first if another process changed the file."""
        if self._stat() != self.stamp:
            with self._locked(fcntl.LOCK_SH):
                if self._stat() != self.stamp:
                    self._load()
        return self.data

    @contextlib.contextmanager
    def change(self):
        """Reload, let the caller change `data`, save; all under one exclusive lock."""
        with self._locked(fcntl.LOCK_EX):
            if self._stat() != self.stamp:
                self._load()
            yield self.data
            self.save()

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix('.tmp')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as handle:
            json.dump(self.data, handle)
        os.replace(tmp, self.path)
        self.stamp = self._stat()

    def prune(self, now: float):
        for kind in ('access', 'refresh'):
            self.data[kind] = {k: v for k, v in self.data[kind].items() if v['expires_at'] > now}


class Provider:
    def __init__(self, state_dir: Path, resource: str, public_url: str, *, approve_timeout: int = 120,
                 ask=ask_on_mac, log=None, clock=time.time, write_allowed: bool = False):
        self.state_dir = Path(state_dir)
        self.store = Store(self.state_dir/'auth.json')
        self.write_allowed = write_allowed
        self.resource, self.public_url = resource, public_url
        self.approve_timeout, self.ask, self.clock = approve_timeout, ask, clock
        self.log = log or (lambda event, **facts: None)
        self.codes: dict[str, AuthorizationCode] = {}
        self.pending: dict[str, dict] = {}
        self.asks: list[float] = []
        self.registrations: list[float] = []

    # -- clients
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        raw = self.store.fresh()['clients'].get(client_id)
        return OAuthClientInformationFull.model_validate(raw) if raw else None

    def client_name(self, client_id: str) -> str | None:
        return (self.store.fresh()['clients'].get(client_id) or {}).get('client_name')

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        now = self.clock()
        if not pairing_open(self.state_dir, now):
            self.log('register_refused', reason='pairing off')
            raise RegistrationError('invalid_client_metadata', PAIRING_OFF)
        self.registrations = [t for t in self.registrations if now-t < 3600]
        if len(self.registrations) >= MAX_REGISTRATIONS_PER_HOUR:
            raise RegistrationError('invalid_client_metadata', 'Too many registrations this hour.')
        self.registrations.append(now)
        name = clean_app_name(client_info.client_name)
        if not name:
            self.log('register_refused', reason='no usable app name')
            raise RegistrationError('invalid_client_metadata', 'The app must give a readable name (client_name).')
        client_info = client_info.model_copy(update={'client_name': name})
        uris = [str(u) for u in client_info.redirect_uris or []]
        if not uris or not all(redirect_allowed(u) for u in uris):
            self.log('register_refused', redirect_uris=uris)
            raise RegistrationError('invalid_redirect_uri', 'Only Claude and Gemini callback addresses are accepted.')
        with self.store.change() as data:
            clients = data['clients']
            if len(clients) >= MAX_CLIENTS:
                in_use = {r['client_id'] for r in data['refresh'].values()}
                stale = sorted((c for c in clients if c not in in_use), key=lambda c: clients[c].get('client_id_issued_at') or 0)
                if not stale:
                    raise RegistrationError('invalid_client_metadata', 'Too many registered clients.')
                del clients[stale[0]]
            clients[client_info.client_id] = client_info.model_dump(mode='json', exclude_none=True)
        self.log('registered', client=client_info.client_id, name=client_info.client_name, redirect_uris=uris)

    # -- sign-in
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and params.resource.rstrip('/') != self.resource:
            raise AuthorizeError('invalid_target', 'Unknown resource.')
        now = self.clock()
        if not pairing_open(self.state_dir, now):
            self.log('authorize_refused', client=client.client_id, reason='pairing off')
            raise AuthorizeError('access_denied', PAIRING_OFF)
        self.asks = [t for t in self.asks if now-t < 3600]
        self.pending = {k: v for k, v in self.pending.items() if now-v['created'] < self.approve_timeout+60}
        if any(p['status'] == 'pending' for p in self.pending.values()):
            raise AuthorizeError('temporarily_unavailable', 'Another sign-in is waiting on the Mac.')
        if len(self.asks) >= MAX_ASKS_PER_HOUR:
            raise AuthorizeError('temporarily_unavailable', 'Too many sign-in attempts this hour.')
        self.asks.append(now)
        rid = secrets.token_urlsafe(32)
        number = f'{secrets.randbelow(1_000_000):06d}'
        where = urlparse(str(params.redirect_uri)).hostname
        asked = list(params.scopes or (client.scope or '').split() or [SCOPE])
        self.pending[rid] = {'client_id': client.client_id, 'params': params, 'number': number, 'created': now,
                             'status': 'pending', 'name': clean_app_name(client.client_name) or 'unnamed app',
                             'where': where}
        wants = 'read + write' if WRITE_SCOPE in asked else 'read-only'
        choices = ('Allow read-only lets it see your agents and terminals. Allow read + write also lets it type '
                   'into your terminals, and open and close terminals.') if self.write_allowed else \
            'Allow read-only lets it see your agents and terminals.'
        text = (f'An app named "{clean_app_name(client.client_name) or "unnamed app"}" wants to connect to Herdr ({wants}).\n'
                f'Sends you back to: {where}\n\n'
                'Type the 6-digit code shown on the sign-in page. Deny if you did not just press Connect.\n\n'
                + choices)
        self.log('asked', client=client.client_id, where=where, scopes=asked)
        asyncio.get_running_loop().create_task(self._decide(rid, text))
        return f'{self.public_url}/consent/{rid}'

    async def _decide(self, rid: str, text: str):
        try:
            choice, typed = await self.ask(text, self.approve_timeout, self.write_allowed)
        except Exception:  # a broken dialog must mean no
            choice, typed = 'deny', ''
        entry = self.pending.get(rid)
        if not entry:
            return
        typed = ''.join(str(typed or '').split())
        right_code = len(typed) == 6 and secrets.compare_digest(typed.encode(), entry['number'].encode())
        scopes = {'read': [SCOPE], 'write': [SCOPE, WRITE_SCOPE] if self.write_allowed else None}.get(choice)
        allowed = bool(right_code and scopes)
        if choice != 'deny' and not right_code:
            self.log('wrong_code', client=entry['client_id'])
        params: AuthorizationParams = entry['params']
        if allowed:
            code = secrets.token_urlsafe(32)
            self.codes[code] = AuthorizationCode(
                code=code, scopes=scopes, expires_at=self.clock()+CODE_TTL,
                client_id=entry['client_id'], code_challenge=params.code_challenge, redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly, resource=self.resource,
                subject='owner')
            entry['redirect'] = construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)
        else:
            entry['redirect'] = construct_redirect_uri(str(params.redirect_uri), error='access_denied',
                                                       error_description='Not approved on the Mac', state=params.state)
        entry['status'] = 'approved' if allowed else 'denied'
        if allowed:
            self.log('approved', client=entry['client_id'], scopes=scopes)
        else:
            self.log('denied', client=entry['client_id'])

    def consent_peek(self, rid: str) -> dict | None:
        entry = self.pending.get(rid)
        return {'number': entry['number'], 'name': entry['name'], 'where': entry['where']} if entry else None

    def consent(self, rid: str) -> dict | None:
        entry = self.pending.get(rid)
        if not entry:
            return None
        view = {'status': entry['status'], 'number': entry['number'], 'name': entry['name'], 'where': entry['where']}
        if entry['status'] != 'pending':
            view['redirect'] = entry['redirect']
            del self.pending[rid]  # the redirect is handed out once
        return view

    # -- codes and tokens
    async def load_authorization_code(self, client, authorization_code: str) -> AuthorizationCode | None:
        code = self.codes.get(authorization_code)
        if code and code.client_id == client.client_id and code.expires_at > self.clock():
            return code
        return None

    async def exchange_authorization_code(self, client, authorization_code: AuthorizationCode) -> OAuthToken:
        if self.codes.pop(authorization_code.code, None) is None:
            raise TokenError('invalid_grant', 'Code already used.')
        return self._issue(client.client_id, authorization_code.scopes)

    async def load_refresh_token(self, client, refresh_token: str) -> RefreshToken | None:
        record = self.store.fresh()['refresh'].get(_hash(refresh_token))
        if not record or record['client_id'] != client.client_id or record['expires_at'] <= self.clock() \
                or record.get('resource') != self.resource:
            return None
        return RefreshToken(token=refresh_token, client_id=record['client_id'], scopes=record['scopes'],
                            expires_at=int(record['expires_at']), resource=self.resource, subject='owner')

    async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        with self.store.change() as data:
            if data['refresh'].pop(_hash(refresh_token.token), None) is None:
                raise TokenError('invalid_grant', 'Refresh token no longer valid.')
            return self._issue(client.client_id, scopes or refresh_token.scopes, data)

    def _issue(self, client_id: str, scopes: list[str], data: dict | None = None) -> OAuthToken:
        if data is None:
            with self.store.change() as data:
                return self._issue(client_id, scopes, data)
        now = self.clock()
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        self.store.prune(now)
        # Each token is tied to the address it was issued for: a changed public_url makes it invalid.
        data['access'][_hash(access)] = {'client_id': client_id, 'scopes': scopes, 'expires_at': now+ACCESS_TTL,
                                         'resource': self.resource}
        data['refresh'][_hash(refresh)] = {'client_id': client_id, 'scopes': scopes, 'expires_at': now+REFRESH_TTL,
                                           'resource': self.resource}
        self.log('token_issued', client=client_id)
        return OAuthToken(access_token=access, token_type='Bearer', expires_in=ACCESS_TTL,
                          refresh_token=refresh, scope=' '.join(scopes))

    async def load_access_token(self, token: str) -> AccessToken | None:
        record = self.store.fresh()['access'].get(_hash(token))
        if not record or record['expires_at'] <= self.clock() or record.get('resource') != self.resource:
            return None
        return AccessToken(token=token, client_id=record['client_id'], scopes=record['scopes'],
                           expires_at=int(record['expires_at']), resource=self.resource, subject='owner')

    async def revoke_token(self, token) -> None:
        with self.store.change() as data:
            for kind in ('access', 'refresh'):
                data[kind].pop(_hash(token.token), None)

    def revoke_all(self) -> int:
        """Sign every app out and bring the Allow box back for every app."""
        from .writes import allow_box_on
        with self.store.change() as data:
            count = len(data['access'])+len(data['refresh'])
            data['access'], data['refresh'] = {}, {}
        allow_box_on(self.state_dir)
        return count

    def drop_write_scopes(self) -> int:
        """Write access is off: remove herdr.write from every stored token for good, so turning writes on again
        needs a new pairing. Returns how many tokens lost it."""
        dropped = 0
        with self.store.change() as data:
            for kind in ('access', 'refresh'):
                for record in data[kind].values():
                    if WRITE_SCOPE in (record.get('scopes') or []):
                        record['scopes'] = [s for s in record['scopes'] if s != WRITE_SCOPE]
                        dropped += 1
        if dropped:
            self.log('write_scope_dropped', tokens=dropped)
        return dropped
