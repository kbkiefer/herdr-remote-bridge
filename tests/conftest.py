import json
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

TERMINALS = {
    'terminals': [
        {'address': 't1x', 'state': 'live', 'cwd': '/tmp/example', 'title': 'Example handoff', 'status_ms': 1,
         'labels': {'where': 'Example App / Docs'}, 'foreground': {'argv': ['claude']},
         'status': {'app': 'claude-code', 'state': 'done', 'msg': 'published; token=abcd1234efgh5678'}},
        {'address': 't2w', 'state': 'live', 'cwd': '/tmp/example', 'title': 'Setup', 'labels': {},
         'status': {'app': 'claude-code', 'state': 'blocked', 'msg': 'Permission needs input'}},
        {'address': 'other-mac/t11', 'state': 'live', 'cwd': '/home/example', 'title': 'OC | Build', 'labels': {},
         'status': {'app': 'opencode', 'state': 'working'}},
        {'address': 't30', 'state': 'live', 'cwd': '/tmp/example', 'title': 'zsh', 'labels': {}, 'argv': ['/bin/zsh'],
         'status': None},
    ],
    'machines': [], 'hidden_finished': 3,
}
DOC = {'value': {'spaces': [{'name': 'Example App', 'folder': '/tmp/example', 'tabs': [
    {'name': 'Docs', 'root': {'type': 'row', 'children': [{'type': 'block', 'content': {'terminal': 't1x'}},
                                                             {'type': 'block', 'content': {'terminal': 't30'}}]}}]}]},
       'version': 3}
ANSWERS = {
    'hello': {'generation': 1},
    'server.status': {'core': {'name': 'test-mac'}, 'version': '0.1.19', 'uptime_ms': 7_200_000, 'live': 4, 'finished': 3},
    'machine.list': {'machines': [{'name': 'other-mac', 'state': 'connected', 'version': '0.1.16'}]},
    'terminal.list': TERMINALS,
    'doc.get': DOC,
}


class FakeCore:
    """A herdr-core socket that answers read calls and records every method it was asked for."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(dir='/tmp', prefix='hrb')
        self.path = Path(self.dir)/'hc.sock'
        self.calls = []
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(str(self.path))
        self.sock.listen(16)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn):
        with conn, conn.makefile('rwb') as stream:
            for line in stream:
                msg = json.loads(line)
                self.calls.append(msg['method'])
                if msg['method'] == 'terminal.read':
                    t = msg['params']['terminal']
                    if t == 'tzz9':
                        reply = {'error': {'code': -32000, 'message': 'no terminal "tzz9"', 'data': {'kind': 'not_found'}}}
                    else:
                        body = '\n'.join(f'line {i}' for i in range(500)) + '\nexport OPENAI_API_KEY=sk-abcdefghijklmnopqrstuv\n'
                        reply = {'result': {'text': body, 'complete': False}}
                elif msg['method'] == 'terminal.get':
                    found = [t for t in TERMINALS['terminals'] if t['address'] == msg['params'].get('terminal')]
                    reply = {'result': found[0] if found else {}}
                else:
                    reply = {'result': ANSWERS.get(msg['method'], {})}
                stream.write((json.dumps({'jsonrpc': '2.0', 'id': msg['id'], **reply})+'\n').encode())
                stream.flush()

    def close(self):
        self.sock.close()
        try:
            os.unlink(self.path)
            os.rmdir(self.dir)
        except OSError:
            pass


@pytest.fixture
def fake_core():
    core = FakeCore()
    yield core
    core.close()
