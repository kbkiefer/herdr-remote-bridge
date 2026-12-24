import pytest

from herdr_remote_bridge.redact import MARK, redact

SECRETS = [
    'sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
    'sk-proj-abcdefghijklmnopqrstuvwxyz012345',
    'sk_live_51HxYzAbCdEfGhIjKlMn',
    'ghp_abcdefghijklmnopqrstuvwxyz0123456789',
    'github_pat_11ABCDEFG0123456789_abcdefghijklmnop',
    'xoxb-1234567890-abcdefghijkl',
    'AKIAIOSFODNN7EXAMPLE',
    'AIzaSyA1234567890abcdefghijklmnopqrstuv',
    'hf_abcdefghijklmnopqrstuvwxyz',
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
    '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    'Q2xhdWRlU2VjcmV0VG9rZW5WYWx1ZTEyMzQ1Njc4OTA',
]


@pytest.mark.parametrize('secret', SECRETS)
def test_known_token_shapes_are_removed(secret):
    out = redact(f'value is {secret} ok')
    assert secret not in out and MARK in out and out.startswith('value is ') and out.endswith(' ok')


@pytest.mark.parametrize('line,hidden', [
    ('export DB_PASSWORD=hunter2isbad', 'hunter2isbad'),
    ('"api_key": "abc123def456"', 'abc123def456'),
    ('TOKEN: ziggy-stardust-77', 'ziggy-stardust-77'),
    ('mysql --password s3cr3tpass -u root', 's3cr3tpass'),
    ('Authorization: Bearer abcdef.ghijkl.mnop', 'abcdef.ghijkl.mnop'),
    ('curl https://someone:pa55word@example.com/x', 'pa55word'),
    ('https://example.com/cb?code=abc123xyz&state=1', 'abc123xyz'),
    ('see https://x.test/a?token=zzzz9999', 'zzzz9999'),
    ('client_secret = "sEcReT-vAlUe"', 'sEcReT-vAlUe'),
])
def test_named_secrets_keep_the_name_and_lose_the_value(line, hidden):
    out = redact(line)
    assert hidden not in out and MARK in out


def test_a_value_redacted_twice_reads_cleanly():
    assert redact('export OPENAI_API_KEY=sk-abcdefghijklmnopqrstuv') == 'export OPENAI_API_KEY=[redacted]'
    assert redact('url?token=sk-abcdefghijklmnopqrstuv&x=1') == 'url?token=[redacted]&x=1'


def test_private_key_blocks_go_whole():
    text = 'before\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nAAAA\n-----END OPENSSH PRIVATE KEY-----\nafter'
    out = redact(text)
    assert 'b3BlbnNz' not in out and out.startswith('before') and out.endswith('after')


@pytest.mark.parametrize('plain', [
    '/opt/example/my-tool/bin/run.py',
    'Ran 578 tests in 251.371s: OK',
    'session 86debf7a-1c2d-4e5f-9a8b-7c6d5e4f3a2b resumed',
    'The tokenizer and password reset docs are in docs/auth.md',
    '⏺ Bash(git status --short)',
])
def test_ordinary_text_is_left_alone(plain):
    assert redact(plain) == plain


@pytest.mark.parametrize('text, secret', [
    ('https://:hunter2pass@db.example.test/app', 'hunter2pass'),
    ('curl -u alice:s3cretpw https://api.example.test', 's3cretpw'),
    ('curl --user alice:s3cretpw https://api.example.test', 's3cretpw'),
    ('mysql -h db -u root -pS3cretPw shop', 'S3cretPw'),
    ('mysql --password=S3cretPw shop', 'S3cretPw'),
    ('machine api.example.test login alice password s3cretpw', 's3cretpw'),
    ('machine api.example.test\n  login alice\n  password s3cretpw', 's3cretpw'),
    ('db.example.test:5432:shop:alice:s3cretpw', 's3cretpw'),
    ('password: correct horse battery staple', 'horse battery staple'),
    ('password=two words', 'two words'),
    ('Your verification code is 482913', '482913'),
    ('OTP: 771204', '771204'),
    ('recovery codes: 8f2k-91xq', '8f2k-91xq'),
    ('seed phrase: abandon ability able about above absent absorb abstract', 'ability able about'),
])
def test_more_secret_shapes_are_removed(text, secret):
    out = redact(text)
    assert secret not in out and MARK in out


@pytest.mark.parametrize('text', [
    'python3 -m pip install -U pytest', 'ssh -p 2222 host.example.test', 'ls -la /tmp',
    'curl -u alice https://api.example.test', 'The verification code expired, ask for a new one.',
    'Enter your password', 'Forgot password? Reset it from the login page.', 'mkdir -p build/out',
    'time: 12:30:45', 'see the seed phrase docs', 'https://example.test:8080/path',
])
def test_normal_text_is_left_alone(text):
    assert redact(text) == text


def test_a_seed_phrase_label_does_not_eat_the_lines_below_it():
    text = 'about the mnemonic\nthe quick brown fox jumps over the dog\nnext: run tests'
    assert redact(text) == text


@pytest.mark.parametrize('text', [
    'Seed phrase:\nabandon ability able about above absent absorb abstract absurd abuse access accident\nnext: run tests',
    'Recovery phrase\n\nabandon ability able about above absent\nabsorb abstract absurd abuse access accident\nnext: run tests',
])
def test_a_seed_phrase_on_the_lines_below_its_label_is_removed(text):
    out = redact(text)
    assert 'abandon' not in out and 'accident' not in out and MARK in out and out.endswith('\nnext: run tests')
