# Security policy

## Reporting a vulnerability

Report it in private first. A public issue tells every operator of the server,
and every attacker, at the same time. Use GitHub's private vulnerability reporting:
<https://github.com/BulzN/gslbd/security/advisories/new>. The report goes to
the security contact, [@BulzN](https://github.com/BulzN). Include the version,
the configuration involved, and a packet capture or a minimal request that shows
the problem.

What happens then:

| When | What |
|---|---|
| Within 7 days | An answer: whether it is confirmed, and how bad it is |
| Within 90 days of the report | A release that fixes it. A problem that anyone can use from the network comes before all other work |
| With that release | A public [advisory](https://github.com/BulzN/gslbd/security/advisories) with the affected versions, how to tell whether you are affected, and what to do if you cannot upgrade. The [changelog](CHANGELOG.md) says the same |

If there is no fix after 90 days, you are free to publish. The advisory credits you
unless you prefer not.

## Scope

gslbd is an authoritative DNS server. In scope are crashes, hangs and lost
answers caused by crafted packets, cookie bypass, rate limit bypass,
amplification beyond what the documentation states, DNSSEC signing or key
handling errors, and admin API authentication problems.
[docs/threat-model.md](docs/threat-model.md) says what is defended, and what is
known and accepted. The limits of the XDP filter are in [docs/xdp.md](docs/xdp.md).

## Support

| Release | Support |
|---|---|
| The latest | Bug fixes and security fixes, in a new release |
| Any older one | None. It gets no security updates from the day the next release is published |

There are no maintenance branches while the major version is 0. Support is given
on GitHub issues by the maintainer in spare time, with no contract behind it.
Should the project end, this file and the README will say so, and the repository
will be archived.

## Known vulnerabilities in dependencies

Each release from v0.4.0 on has an OpenVEX file (`gslbd_<version>.openvex.json`).
It lists the known vulnerabilities of the Go modules in the binary, and for each
whether gslbd calls the vulnerable code. [CONTRIBUTING.md](CONTRIBUTING.md#dependencies)
has the policy for them.

## Secrets of the project

The project holds as few as it can. A secret that does not exist needs no rotation.

- **Stored.** None. The repository has no Actions secrets, deploy keys or signing keys.
- **Used in CI.** Only the token that GitHub issues for each job. It is read-only
  unless a job of the release asks for more, and it ends with the job. Pull requests from
  forks get the read-only one. Releases are signed with a certificate that Sigstore issues for the
  workflow and that is valid for ten minutes.
- **Access.** Only through a maintainer's GitHub account, which must have two-factor
  authentication ([MAINTAINERS.md](MAINTAINERS.md)).
- **Kept out of the code.** `make secrets` scans every commit, and CI repeats it.
  GitHub's push protection refuses a push with a known kind of secret.
- **If one leaks.** It is revoked first and removed from the code second, because the
  history is public. If a secret must be added one day, it goes into a protected
  GitHub environment, and is replaced once a year and whenever a maintainer leaves.

The secrets of a server (cookie secret, admin token, DNSSEC keys) belong to whoever
runs it. [docs/xdp.md](docs/xdp.md#6-cookie-secrets-and-rotation) and
[docs/compliance.md](docs/compliance.md#dnssec) describe how to replace them.

## Checking a download

Releases are signed from v0.4.0 on.
[Verify a release](docs/cloud-native.md#verify-a-release) has the commands and
the identity to expect.
