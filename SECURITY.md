# Security policy

## Reporting a vulnerability

A security problem should be reported in private first. A public issue
tells every operator of the server, and every attacker, at the same time.
Use GitHub's private vulnerability reporting on this repository, under the
Security tab, "Report a vulnerability". Include the version, the
configuration involved, and a packet capture or a minimal request that
shows the problem.

You can expect an answer within seven days. A fix is released before the
details are made public, and the reporter is credited unless they prefer not.

## Supported versions

Only the latest release receives security fixes.

## Scope

gslbd is an authoritative DNS server. The following are in scope: crashes or
hangs from crafted packets, cache or cookie bypass, rate limit bypass,
amplification beyond what the documentation states, DNSSEC signing or key
handling errors, and admin API authentication problems. The XDP filter limits
that are already documented in docs/xdp.md are known and are not
vulnerabilities.
