"""Talks to herdr-core's JSON-RPC socket. Only methods on READ_METHODS can be called.

herdr-core (`hc`) is what runs the terminals on this Mac in the newer Herdr app. Its socket also offers methods that type
into terminals, run programs, read or write any file and stop the core. Those are listed in
WRITE_METHODS and refused unless a Core is made with allow_write=True. The bridge never does that: its write
tools (writes.py, terminals.py) go through the `hc` command after the owner's settings allow them, so this
socket stays read-only. Anything on neither list is refused always.
"""
from __future__ import annotations

import json
import re
import socket
from pathlib import Path

READ_METHODS = frozenset({'hello', 'server.status', 'terminal.list', 'terminal.get', 'terminal.read',
                          'machine.list', 'doc.get'})
# Listed so they are known and refused. The bridge's Core never sets allow_write.
WRITE_METHODS = frozenset({'terminal.send', 'terminal.keys', 'terminal.interrupt', 'terminal.run',
                           'terminal.kill', 'terminal.rm', 'terminal.keep', 'terminal.label', 'terminal.put',
                           'terminal.attach', 'terminal.wait', 'machine.exec', 'machine.add', 'machine.connect',
                           'machine.rename', 'machine.rm', 'file.read', 'file.write', 'file.edit', 'doc.set',
                           'events.subscribe', 'server.stop', 'server.restart', 'templates.list'})
READABLE_DOCS = frozenset({'herdr-app'})
ADDRESS = re.compile(r'^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,62}/)?t[0-9a-z]{1,8}$')


class HerdrError(Exception):
    pass


class Refused(HerdrError):
    pass


class Core:
    def __init__(self, path: Path, allow_write: bool = False, timeout: float = 10):
        self.path, self.allow_write, self.timeout = Path(path), allow_write, timeout

    def call(self, method: str, params: dict | None = None):
        if method == 'doc.get' and (params or {}).get('name') not in READABLE_DOCS:
            raise Refused('only the herdr-app layout document can be read')
        if method not in READ_METHODS and not (self.allow_write and method in WRITE_METHODS):
            raise Refused(f'{method} is not allowed: this bridge is read-only')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            try:
                sock.connect(str(self.path))
            except OSError as error:
                import sys
                print(f'herdr-remote-bridge: herdr-core socket {self.path}: {error}', file=sys.stderr, flush=True)
                raise HerdrError('herdr-core is not answering (is Herdr running? details are in the log on the Mac)') from error
            stream = sock.makefile('rwb')
            self._send(stream, 1, 'hello', {'generation': 1})
            self._receive(stream, 1)
            self._send(stream, 2, method, params or {})
            return self._receive(stream, 2)

    @staticmethod
    def _send(stream, ident, method, params):
        stream.write((json.dumps({'jsonrpc': '2.0', 'id': ident, 'method': method, 'params': params})+'\n').encode())
        stream.flush()

    @staticmethod
    def _receive(stream, ident):
        while True:
            line = stream.readline(32 << 20)
            if not line:
                raise HerdrError('herdr-core closed the connection')
            message = json.loads(line)
            if message.get('id') != ident:
                continue
            if 'error' in message:
                error = message['error']
                raise HerdrError(f"{error.get('message', 'error')} ({(error.get('data') or {}).get('kind', 'error')})")
            return message.get('result')
