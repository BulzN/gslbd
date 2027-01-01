# Test image for make e2e, make chaos and make bpf: the Go toolchain of
# the build image plus what the suites drive from outside gslbd.
#   iproute2        network namespaces, veth pairs, tc netem
#   bind9-dnsutils  delv: BIND's DNSSEC validator
#   unbound-host    Unbound's validator (libunbound): the second, independent one
#   bird2           a BGP daemon on each side of a veth pair: the host exports
#                   gslbd's anycast routes, the router learns them
#   fstrm-bin       fstrm_capture: libfstrm's Frame Streams reader, the dnstap
#                   collector (bind9-dnsutils' dnstap-read decodes its file)
#   chromium        the browser the operator page is driven in (TestUI*),
#                   headless, over the DevTools protocol on a pipe
#   clang, llvm, libbpf-dev   to compile the XDP program (make bpf)
FROM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 python3-scapy wireguard-tools bind9-dnsutils unbound-host fstrm-bin bird2 chromium clang llvm libbpf-dev \
 && rm -rf /var/lib/apt/lists/* \
 && ln -sf /usr/include/$(uname -m)-linux-gnu/asm /usr/include/asm
