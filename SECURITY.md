# Security: Remote Bridge for Herdr (unofficial)

This bridge can let a remote app type into terminals on your Mac, so security problems matter.

## Reporting a problem

Please report security problems privately. **Do not open a public issue for them.**

Use GitHub's private vulnerability reporting on this repository: open the **Security** tab, then choose
**Report a vulnerability**. Only the maintainer sees the report.

Say what you found, how to reproduce it, and what an attacker could do with it. You should get an answer within
a week. Please give the maintainer reasonable time to fix it before you publish details.

## What counts

- Getting a token, or reading or writing, without the owner's approval on the Mac.
- Getting past pairing, the six-digit code, the Allow box, the hourly limit or the recheck after Allow.
- Running a command other than the fixed ones `open_terminal` allows.
- Secrets leaving the Mac that the redaction should have removed.

## Not in scope

- Anything that needs the owner to turn the Allow box off, choose "risky" mode, or approve the request. An
  approved line in a plain terminal can do anything the owner can, including changing the bridge's settings;
  `protected_terminals` only limits the bridge's own tools.
- Problems in Herdr itself (this project is not part of Herdr), in your tunnel, or in the chat app (report those to their makers).
