import pytest

from herdr_remote_bridge import tools
from herdr_remote_bridge.hc import Core, HerdrError


@pytest.fixture
def core(fake_core):
    return Core(fake_core.path)


def test_status(core):
    s = tools.herdr_status(core)
    assert s['version'] == '0.1.19' and s['uptime_hours'] == 2.0
    assert s['machines'] == [{'name': 'other-mac', 'state': 'connected', 'version': '0.1.16'}]
    assert s['agents_by_state'] == {'done': 1, 'blocked': 1, 'working': 1}


def test_layout_places_panes_in_tabs_and_lists_the_rest(core):
    layout = tools.list_layout(core)
    tab = layout['spaces'][0]['tabs'][0]
    assert layout['spaces'][0]['space'] == 'Example App' and tab['tab'] == 'Docs'
    assert [p['pane'] for p in tab['panes']] == ['t1x', 't30']
    assert {p['pane'] for p in layout['other']} == {'t2w', 'other-mac/t11'}
    assert layout['machines'] == ['this Mac', 'other-mac']


def test_agents_sorted_by_urgency_with_filter_and_redacted_messages(core):
    agents = tools.list_agents(core)
    assert [a['pane'] for a in agents['agents']] == ['t2w', 'other-mac/t11', 't1x']  # blocked, working, done; zsh left out
    assert 'abcd1234efgh5678' not in str(agents)
    assert agents['agents'][1]['machine'] == 'other-mac'
    assert [a['pane'] for a in tools.list_agents(core, 'blocked')['agents']] == ['t2w']
    with pytest.raises(ValueError):
        tools.list_agents(core, 'sleeping')


def test_read_pane_clamps_lines_and_redacts(core):
    text = tools.read_pane(core, 't1x', lines=5)
    assert text.splitlines()[:4] == ['line 496', 'line 497', 'line 498', 'line 499']
    assert 'sk-abcdef' not in text and '[redacted]' in text
    assert len(tools.read_pane(core, 'other-mac/t11', lines=10_000).splitlines()) == tools.MAX_LINES


@pytest.mark.parametrize('bad', ['', 't1x; rm -rf /', '../t1', 'other-mac/t11/x', 'T1X'])
def test_read_pane_refuses_odd_addresses(core, bad):
    with pytest.raises(ValueError):
        tools.read_pane(core, bad)


def test_read_pane_reports_unknown_panes(core):
    with pytest.raises(HerdrError, match='no terminal'):
        tools.read_pane(core, 'tzz9')


def test_logs_only_from_the_allow_list_and_redacted(core, tmp_path):
    log = tmp_path/'core.log'
    log.write_text(''.join(f'event {i}\n' for i in range(300)) + 'connect ok token=abcdefgh12345678\n')
    files = {'core': str(log), 'holder': str(tmp_path/'missing.log')}
    out = tools.recent_logs(core, 'core', 3, log_files=files)
    assert out.splitlines() == ['event 298', 'event 299', 'connect ok token=[redacted]']
    assert 'no holder log' in tools.recent_logs(core, 'holder', log_files=files)
    with pytest.raises(ValueError):
        tools.recent_logs(core, '/etc/passwd', log_files=files)
