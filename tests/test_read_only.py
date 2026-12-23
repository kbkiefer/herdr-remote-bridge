import pytest

from herdr_remote_bridge import tools
from herdr_remote_bridge.hc import READ_METHODS, WRITE_METHODS, Core, Refused


@pytest.mark.parametrize('method', sorted(WRITE_METHODS) + ['made.up', 'rpc.discover'])
def test_nothing_but_read_methods_reach_the_socket(fake_core, method):
    core = Core(fake_core.path)
    with pytest.raises(Refused):
        core.call(method, {'terminal': 't1x', 'text': 'rm -rf ~', 'keys': ['enter'], 'name': 'herdr-app'})
    assert method not in fake_core.calls


def test_only_the_layout_document_is_readable(fake_core):
    core = Core(fake_core.path)
    with pytest.raises(Refused):
        core.call('doc.get', {'name': 'secrets'})
    assert core.call('doc.get', {'name': 'herdr-app'})['version'] == 3


def test_read_and_write_lists_do_not_overlap():
    assert not READ_METHODS & WRITE_METHODS
    assert 'file.read' in WRITE_METHODS  # it can read any file on any machine, so it is not "read-only" here


def test_write_methods_need_the_flag_and_even_then_only_listed_ones(fake_core):
    core = Core(fake_core.path, allow_write=True)
    core.call('terminal.keys', {'terminal': 't1x', 'keys': ['esc']})
    assert 'terminal.keys' in fake_core.calls
    with pytest.raises(Refused):
        core.call('made.up')


class Recorder:
    def __init__(self):
        self.tools = []

    def tool(self, name=None, annotations=None, **_):
        def add(fn):
            self.tools.append((name, annotations))
            return fn
        return add


def test_register_adds_only_read_tools_unless_write_is_on(fake_core, monkeypatch):
    def poke(core, pane: str) -> str:
        return 'would type'
    monkeypatch.setattr(tools, 'WRITE_TOOLS', [poke])
    off, on = Recorder(), Recorder()
    tools.register(off, Core(fake_core.path), allow_write=False)
    tools.register(on, Core(fake_core.path), allow_write=True, desk=object())
    assert [n for n, _ in off.tools] == ['herdr_status', 'list_layout', 'list_agents', 'read_pane', 'wait_for_terminal', 'recent_logs']
    assert all(a.read_only_hint and not a.destructive_hint for _, a in off.tools)
    assert ('poke' in [n for n, _ in on.tools]) and not [a for n, a in on.tools if n == 'poke'][0].read_only_hint


def test_enable_write_in_the_config_is_enough_and_nothing_else_turns_it_on(monkeypatch, tmp_path):
    from herdr_remote_bridge.config import Config, load
    monkeypatch.delenv('HERDR_BRIDGE_ENABLE_WRITE', raising=False)
    assert not Config().write_allowed and Config(enable_write=True).write_allowed
    monkeypatch.setenv('HERDR_BRIDGE_ENABLE_WRITE', '1')     # the old second switch no longer turns writes on
    assert not Config().write_allowed
    path = tmp_path/'config.json'
    path.write_text('{"enable_write": true}')
    assert load(path).write_allowed
    path.write_text('{"enable_write": "true"}')              # only a real true counts
    assert not load(path).write_allowed
