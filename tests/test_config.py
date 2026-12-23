"""Settings: no public address by default, the safer approval mode, projects and protected_terminals. Invented data."""
import json

import pytest

from herdr_remote_bridge import config


def write(tmp_path, data):
    path = tmp_path/'config.json'
    path.write_text(json.dumps(data))
    return path


def test_defaults_serve_on_this_mac_only_and_ask_before_every_write(tmp_path):
    cfg = config.load(tmp_path/'missing.json')
    assert cfg.public_url == '' and cfg.url == f'http://127.0.0.1:{config.DEFAULT_PORT}' and cfg.host == '127.0.0.1'
    assert config.DEFAULT_PORT == 7431 and cfg.write_approval == 'every' and cfg.projects == {} and cfg.protected_terminals == ()
    assert cfg.enable_write is False


def test_public_url_projects_and_patterns_are_read(tmp_path):
    cfg = config.load(write(tmp_path, {'public_url': 'https://herdr.example.com/', 'write_approval': 'risky',
                                       'projects': {'site': '~/Code/site'}, 'protected_terminals': ['prod-*']}))
    assert cfg.url == 'https://herdr.example.com' and cfg.resource == 'https://herdr.example.com/mcp'
    assert cfg.write_approval == 'risky' and cfg.projects['site'].endswith('/Code/site')
    assert not cfg.projects['site'].startswith('~') and cfg.protected_terminals == ('prod-*',)


@pytest.mark.parametrize('data', [{'host': '0.0.0.0'}, {'write_approval': 'never'}, {'public_url': 'http://example.com'},
                                  {'projects': ['a']}, {'projects': {'a': 1}}, {'protected_terminals': 'prod-*'}])
def test_bad_settings_stop_the_start(tmp_path, data):
    with pytest.raises(SystemExit):
        config.load(write(tmp_path, data))


def test_the_old_never_close_name_is_refused_with_the_new_name(tmp_path):
    path = tmp_path/'config.json'
    path.write_text(json.dumps({'never_close': ['prod-*']}))
    with pytest.raises(SystemExit, match='protected_terminals'):
        config.load(path)


def test_socket_and_log_files_expand_the_home_folder(tmp_path):
    cfg = config.load(write(tmp_path, {'socket': '~/herdr/x.sock', 'log_files': {'core': '~/herdr/core.log'}}))
    home = str(config.Path.home())
    assert str(cfg.socket) == home+'/herdr/x.sock' and cfg.log_files == {'core': home+'/herdr/core.log'}


def test_bad_log_files_stop_the_start(tmp_path):
    with pytest.raises(SystemExit):
        config.load(write(tmp_path, {'log_files': ['~/core.log']}))
