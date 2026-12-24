"""Remove anything that looks like a secret before text leaves this Mac. Best effort: pattern-based, so it cannot
catch everything.

Errs on the side of hiding: long random-looking strings go too, even when they are only ids.
"""
from __future__ import annotations

import re

MARK = '[redacted]'
NAMES = r'(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|' \
        r'client[_-]?secret|auth(?:orization)?|session[_-]?key|cookie|credential|bearer)'

PATTERNS = [
    # Whole private key blocks.
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)', re.S),
    # Known token shapes.
    re.compile(r'\bsk-ant-[A-Za-z0-9_-]{8,}'),
    re.compile(r'\b(?:sk|rk|pk)[-_](?:live|test|proj)[-_][A-Za-z0-9_-]{8,}'),
    re.compile(r'\bsk-[A-Za-z0-9_-]{16,}'),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{16,}'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{16,}'),
    re.compile(r'\bglpat-[A-Za-z0-9_-]{16,}'),
    re.compile(r'\bxox[abposr]-[A-Za-z0-9-]{8,}'),
    re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
    re.compile(r'\bAIza[0-9A-Za-z_-]{30,}'),
    re.compile(r'\bnpm_[A-Za-z0-9]{30,}'),
    re.compile(r'\bhf_[A-Za-z0-9]{20,}'),
    re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'),   # JWT
    re.compile(r'\b(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/[^\s"\'<>]+'),
]
# "Bearer xyz", "Authorization: Basic xyz"
SCHEME = re.compile(r'\b(Bearer|Basic|Token)(\s+)[A-Za-z0-9._~+/=-]{8,}', re.I)
# password=xyz, "api_key": "xyz", TOKEN: xyz, --password xyz
NAMED = re.compile(r'(?i)(\b[\w.-]*' + NAMES + r'[\w.-]*["\']?\s*(?:[:=]|=>)\s*["\']?|--' + NAMES + r'[\w-]*[ =]["\']?)'
                   r'(?!\[redacted\])([^\s"\'&,;)}\]]{4,})')
# https://user:secret@host and https://:secret@host
USERINFO = re.compile(r'(\b[a-z][a-z0-9+.-]*://[^\s:/@]*:)([^\s@/]+)(@)', re.I)
# curl -u user:pass, curl --user user:pass (the user stays)
CURL_USER = re.compile(r'(\s(?:-u|--user)(?:\s+|=)["\']?[^\s:"\']+:)([^\s"\']+)')
# mysql -pSECRET (only on a mysql-family command line; --password= is caught by NAMED)
MYSQL_P = re.compile(r'(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n]*?\s-p)([^\s-][^\s]*)')
# .netrc: "machine h login u password p", or an indented "password p" line
NETRC = re.compile(r'(?im)(\blogin\s+\S+\s+password\s+|^[ \t]+password[ \t]+)(\S+)')
# .pgpass: host:port:database:user:password
PGPASS = re.compile(r'(?m)^([^\s:#]+:(?:\d+|\*):[^\s:]+:[^\s:]+:)(\S+)$')
# "password: two words here" and "password=..." lose the whole rest of the line
PASSWORD_LINE = re.compile(r'(?im)(\bpass(?:word|phrase)\s*[:=]\s*)(?!\[redacted\]\s*$)(\S[^\n]*)$')
# Labelled one-time codes (must hold a digit) and seed phrases (rest of the line)
ONE_TIME = re.compile(r'(?i)(\b(?:otp|one[- ]time (?:code|password|passcode)|verification code|(?:2fa|mfa|totp) code|'
                      r'security code|login code|backup codes?|recovery codes?)\b(?:\s+is)?\s*[:=]?\s*)'
                      r'((?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]{4,24})\b')
SEED_LABEL = r'(\b(?i:seed phrase|recovery phrase|mnemonic(?: phrase)?|seed words)\b(?:[ \t]{1,9}is)?[ \t]{0,9}[:=]?'
SEED = re.compile(r'(?m)'+SEED_LABEL+r'[ \t]{0,9})(?<=[ \t:=])((?i:[a-z]+(?:[ \t]{1,9}[a-z]+){5})[^\n]*)$')
# The words on the lines below the label: 12 to 24 short lowercase words that end a line, so ordinary lines stay.
SEED_BELOW = re.compile(r'(?m)'+SEED_LABEL+r'\s{1,9})([a-z]{3,8}(?:\s{1,9}[a-z]{3,8}){11,23})(?=[ \t]*$)')
# ?token=...&sig=...
QUERY = re.compile(r'([?&](?:' + NAMES + r'|sig|signature|code|key|k)=)([^&\s"\'#]+)', re.I)
# Long random-looking runs: 32+ hex, or 32+ base64-ish with upper, lower and digits.
HEX = re.compile(r'(?<![A-Za-z0-9])[0-9a-fA-F]{32,}(?![A-Za-z0-9])')
RANDOM = re.compile(r'(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9_+/=-])')


def _looks_random(word: str) -> bool:
    return any(c.islower() for c in word) and any(c.isupper() for c in word) and any(c.isdigit() for c in word)


def redact(text: str) -> str:
    if not text:
        return text
    for pattern in PATTERNS:
        text = pattern.sub(MARK, text)
    text = SCHEME.sub(lambda m: m.group(1)+m.group(2)+MARK, text)
    for pattern in (PASSWORD_LINE, CURL_USER, MYSQL_P, NETRC, PGPASS, ONE_TIME, SEED, SEED_BELOW):
        text = pattern.sub(lambda m: m.group(1)+MARK, text)
    text = USERINFO.sub(lambda m: m.group(1)+MARK+m.group(3), text)
    text = QUERY.sub(lambda m: m.group(1)+MARK, text)
    text = NAMED.sub(lambda m: m.group(1)+MARK if m.group(2) != MARK else m.group(0), text)
    text = HEX.sub(MARK, text)
    return RANDOM.sub(lambda m: MARK if _looks_random(m.group(0)) else m.group(0), text)
