# Licenses

This is the plain account of whose work this is, and which other licenses
come along with it. It is not legal advice. If you are about to ship gslbd,
or to let other people query a version you changed, read [LICENSE](../LICENSE)
yourself. Where the answer matters to a company, ask a lawyer.

## 1. The license of gslbd

The copyright notice is [COPYRIGHT](../COPYRIGHT), in the name BulzN, year
2026. The permission to use the program is the GNU Affero General Public
License, version 3. The full text is [LICENSE](../LICENSE). That text was
not edited. The Free Software Foundation wrote it, and the license itself
forbids changing it. Editing the words would make the file something other
than the AGPL, and then nobody could tell which terms apply.

The AGPL is a copyleft license, like the GNU GPL, with one addition that
matters for a DNS server. Section 13 says that if you modify the program
and let other people interact with it over a network, you must offer those
people the source of your version. In short.

1. A person may run `gslbd` unmodified for any purpose, without sharing anything.
2. A person may modify it for private use, without sharing anything, as long as nobody else interacts with it over a network.
3. A person who modifies it and runs it so that others use it, for example as a public name server, must offer those users the corresponding source of the modified version, under the same license.
4. A person who distributes copies, modified or not, must pass on the same rights, including the source.

Contributions to this repository are accepted under the same license.

## 2. Third-party software that is linked into the binary

The binary contains the Go standard library and the modules below. Their licenses are all permissive and compatible with the AGPL. The list was produced from the modules that `go list -deps ./cmd/gslbd` reports, and it must be produced again whenever `go.mod` changes.

| Module | License |
|---|---|
| Go standard library and `golang.org/x/net`, `x/sys`, `x/text` | BSD-3-Clause |
| `google.golang.org/protobuf` | BSD-3-Clause |
| `github.com/google/uuid` | BSD-3-Clause |
| `github.com/miekg/dns` | BSD-3-Clause |
| `cuelang.org/go` | Apache-2.0 |
| `github.com/cockroachdb/apd/v3` | Apache-2.0 |
| `github.com/protocolbuffers/txtpbfmt` | Apache-2.0 |
| `github.com/cilium/ebpf` | MIT |
| `github.com/oschwald/maxminddb-golang/v2` | ISC |
| `github.com/emicklei/proto` | MIT |
| `github.com/goccy/go-yaml` | MIT |
| `github.com/mitchellh/go-wordwrap` | MIT |
| `github.com/pelletier/go-toml/v2` | MIT |
| `go.yaml.in/yaml/v3`, `gopkg.in/yaml.v3` | MIT, with a NOTICE file |

The operator page is written in this repository: Go templates and one stylesheet in `internal/admin/page`, with no JavaScript, no fonts and no third-party code, so it adds nothing to this list.

Two conditions follow from these licenses. The MIT and BSD licenses require that the copyright notice and the license text travel with the software. The Apache license requires the same, and it also requires that the contents of any NOTICE file be kept. The two YAML modules carry one. From v0.4.0 on, the image holds all of them in `/licenses` and each release tarball in `licenses/`, collected by `scripts/notices.sh` from the modules that are in the binary. Releases up to v0.3.0 lack them. A person who passes the binary on should pass that directory on too. `make vuln` fails when a dependency has a license other than MIT, BSD, ISC or Apache-2.0.

Apache-2.0 code may be combined into an AGPL-3.0 work. The reverse is not true, so a project that wants to reuse `gslbd` code under the Apache license cannot do so.

## 3. Software used only to build and to test

These are not part of the binary, and they carry their own terms.

| Component | License | Used for |
|---|---|---|
| `github.com/tetratelabs/wazero` | Apache-2.0 | The deterministic simulation. |
| `github.com/maxmind/mmdbwriter`, `go4.org/netipx` | Apache-2.0 or MIT, BSD-3-Clause | Writing GeoIP test databases. |
| `fstrm_capture` (libfstrm), BIND `dnstap-read` | MIT, MPL-2.0 | Reading the dnstap stream in the end-to-end tests. |
| `scapy` | GPL-2.0 | Packet tests. It runs as a separate program and is not linked. |
| BIND `delv`, Unbound | MPL-2.0, BSD-3-Clause | Validating DNSSEC answers in the end-to-end tests. |
| `clang`, `llvm`, `libbpf` | Apache-2.0 with exceptions, LGPL-2.1 or BSD-2-Clause | Rebuilding the XDP object. |
| Docker, kind, Syft, Grype | Apache-2.0 | Images, cluster tests, bill of materials and scanning. |
| Chromium | BSD-3-Clause and others | Driving the operator page in the end-to-end tests. |

Running a GPL program as a separate process does not place its license on this project. Their licenses were not re-checked file by file, and the table gives the usual terms of each project.

## 4. The XDP program and the kernel license string

The file `internal/xdpfilter/bpf/filter.c` is part of `gslbd` and is licensed like the rest. It differs in one respect. A program loaded into the Linux kernel must declare a license, and the kernel allows the helper functions that are marked GPL-only only to programs that declare a GPL-compatible one. The string `AGPL` is not on the kernel's list. The program therefore declares `Dual MIT/GPL`, as many eBPF programs do.

The owner of the code may license it under more than one license, so this is consistent. A person who receives the compiled object receives it under the declaration inside it, which permits the kernel to run it. A person who modifies and distributes the source of this file should keep that declaration, or the program will fail to load. The source header says the same.

## 5. Software that was read but not copied

The design took ideas from other projects. No source code was copied from them. Ideas, algorithms and protocols are not covered by copyright, and the projects are named here so that this is clear.

| Project | License | Relationship |
|---|---|---|
| OpenGSLB | AGPL-3.0 or commercial | Features were studied. The code was not read for copying. |
| gdnsd | GPL-3.0 in part, MIT in part | Design ideas only. |
| katran, glb-director | GPL-2.0, BSD-3-Clause | Design ideas only. |
| Vinyl Cache | BSD-2-Clause | Configuration ideas and the query log. |

Anyone who contributes code must not copy from a project whose license is not compatible with the AGPL, and must say where an idea came from.

## 6. Container images

The container image is built on images from the Red Hat Hardened Images catalog, pinned by digest. Those images, and the Go toolchain used to build, carry their own licenses and are subject to their own terms of use. The Go cryptographic module that makes the build FIPS 140-3 is part of the Go distribution and is BSD-3-Clause licensed. The license of the base image should be read from the image itself, with the bill of materials, before the image is redistributed. This project makes no statement about it.

## 7. What a user should do

1. Keep [COPYRIGHT](../COPYRIGHT) with every copy. That file is how the work is named. Stripping it off is not a styling choice.
2. Read [LICENSE](../LICENSE), and in particular section 13, if other people will reach the service.
3. Keep the notices of the third-party components when redistributing.
4. Produce the bill of materials with `make sbom` for the exact build that is shipped, because the answer changes with the dependencies.
5. If a modified build is offered as a service, publish its source, or make it available on request as the license says.
6. Running the unmodified program inside a company, with no one outside querying it, does not require a credit line and does not require publishing source. Offering a changed version to other people does.
7. A product that cannot accept the AGPL needs a different license, agreed with the copyright holder. Do not assume that such a license exists.
