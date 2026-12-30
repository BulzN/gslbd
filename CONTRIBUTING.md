# Contributing

Questions, problems and proposals go to
[GitHub issues](https://github.com/BulzN/gslbd/issues), security problems to
[SECURITY.md](SECURITY.md) instead. For anything larger than a fix, open an issue
first, so that no work is lost on something the project does not want. The README
lists what was [deliberately not built](README.md#deliberately-not-built).

## Building

You need Go in the version of [go.mod](go.mod), which `go` downloads by itself, and
make. Docker is needed for the Linux suites, the image and the XDP program.

```sh
go build ./cmd/gslbd   # the server, without the XDP filter
make bpf               # compile the XDP program, go build then includes it
make image             # the container image, as released
```

The libraries are in `go.mod`. The compiler, the BPF headers and the tools the tests drive
are in [Dockerfile](Dockerfile) and [e2e/image/Dockerfile](e2e/image/Dockerfile).

## What a change needs

- **A test.** Every major change adds or updates an automated test. Major is anything that
  a user or a client can notice: a feature, a bug fix, a setting, an answer on the wire, a
  metric. A feature is not done until a test drives the real binary (`e2e/`). A bug fix
  brings a test that fails without it.
- **Green checks.** Run `make check` before sending it.
- **Simplicity.** No setting and no code for a case nobody has. An existing
  function comes before a new one, and the standard library before a dependency.
- **No allocation and no lock where a query is answered.** Tests check that. If a
  change is meant to make something faster, show the measurement.
- **Evidence.** A claim in the documentation needs a test, a measurement or a reference.
- **Style.** `gofmt` and the linters in [.golangci.yml](.golangci.yml) decide about
  Go. Comments say why, not what. Documents use plain sentences. `unsafe` stays in the
  two files that have it.
- **The license line.** New files carry `SPDX-License-Identifier: AGPL-3.0-or-later`.
- **The changelog.** What a user notices goes into [CHANGELOG.md](CHANGELOG.md).

Send a pull request against `main`. One change for each, with a message that says why.

## Tests

| Command | What it tests | Needs |
|---|---|---|
| `make lint` | Go vet, static analysis, security rules (gosec), for macOS and Linux | |
| `make secrets` | No secret in any commit | |
| `make vuln` | Dependencies, see below | |
| `make test` | The unit tests, with the race detector | |
| `make dst` | Hours of operation in simulated time, with faults, repeatable from a seed | |
| `make e2e` | The real binary over real sockets, against other DNS software | Docker |
| `make chaos` | XDP, tunnels, anycast, packet loss, exhausted resources | Docker, privileged |
| `make k8s-e2e` | The image in a kind cluster, under the restricted Pod Security Standard | Docker, kind |
| `make fuzz` | One minute of random packets at the parser | |

`make check` runs all but the last. A failed test names what it expected. The simulation
prints the seed that repeats the failure.

[CI](.github/workflows/ci.yml) runs the same commands, except `make fuzz`, on every pull request and on
every push to `main`. A release runs them once more and publishes nothing unless all
pass. CodeQL runs next to them.

## Dependencies

**Choosing.** The binary runs with the rights of a name server, so each module in it is
a risk. One is added only when writing the same thing would be worse: a standard's
format, cryptography, the kernel's interfaces. It must be maintained and have a license from the list below. What it brings
along counts too. GoBGP was turned down for its 144 modules.

**Obtaining.** Go modules come through the Go module proxy, and `go.sum` holds their
hashes, which the public checksum database confirms. Base images and tools are pinned
by digest, GitHub Actions by commit.

**Tracking.** `go.mod` is the list. Dependabot proposes updates weekly. Every release has a bill of
materials for each binary.

**What blocks a change.** `make vuln` runs on every pull request and before every release,
and it fails on

- a known vulnerability in any module, whether or not gslbd calls the code,
- a module reported as malicious (OpenSSF malicious-packages),
- a license other than MIT, BSD, ISC or Apache-2.0.

There is no severity below which one is ignored. The fix is to update, replace or remove
the module. When gslbd is not affected and there is no fixed version, an entry
in `osv-scanner.toml` with the reason and an end date lets it pass, and the release's OpenVEX
file says the same. No release is made with an open finding.

## Findings of static analysis

`golangci-lint` (with gosec) and CodeQL run on every pull request. Any finding of
`golangci-lint` blocks the change, whatever its severity. It is fixed, or it is a false alarm, and then a `//nolint` with
the name of the rule and the reason stays at that line. A rule that is off for the
whole project has its reason in [.golangci.yml](.golangci.yml). GitHub does not block a
change for a finding of CodeQL. The maintainer reads each one, and fixes it or closes it with the reason.

## Your rights in what you send

By sending a change you state that you wrote it, or otherwise have the right to submit
it, and you agree that it is licensed under the AGPL v3 or later, like the rest of the
project. [GitHub's terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service#6-contributions-under-repository-license)
say the same for every contribution. The notice in [COPYRIGHT](COPYRIGHT) stays.
Your own copyright in what you wrote stays yours. The license is what lets the project
keep it.

## Conduct

Criticism belongs to the code, the measurements and the arguments, never to the
person. Harassment, insults and personal attacks are not accepted, the maintainer
removes access or blocks accounts that do not keep to this.
