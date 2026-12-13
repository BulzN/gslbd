// gslbd configuration in CUE. CUE is not Turing complete: no recursion or
// unbounded loops, so evaluation always terminates. It runs once, at load
// time, and gslbd compiles the result into its immutable snapshot. That is
// Vinyl's lesson from VCL (configuration as code, compiled and checked
// before it is used) without running operator code on the query path.
//
// Validate:  gslbd -check -config examples/gslb.cue
// Export:    cue export --out yaml examples/gslb.cue

// Data: the sites and the services that run in all of them.
_sites: {
	eu: {ip: "192.0.2.10", networks: ["10.10.0.0/16"], fallback: ["us"]}
	us: {ip: "198.51.100.10", networks: ["10.20.0.0/16"], fallback: ["eu"]}
}
_services: ["api", "www", "img", "cdn"]

listen: {dns: ["127.0.0.1:5353"], admin: "127.0.0.1:9353"}
dns: {
	max_udp_size: 1232 // RFC 9715
	nsid:         "pop-1"
}

zones: [{
	name: "gslb.example.com"
	ns: ["ns1.example.net", "ns2.example.org"] // RFC 2182: at least two, on different networks
	minimum: 30
}]

checks: web: {type: "http", path: "/healthz", interval: "2s", timeout: "1s", rise: 2, fall: 3}

topology: {for name, s in _sites {(name): {networks: s.networks, fallback: s.fallback}}}

// One domain per service, one backend per site: 4 x 2 generated, 0 repeated.
domains: [for svc in _services {
	name:   "\(svc).gslb.example.com"
	check:  "web"
	rampup: "30s"
	backends: [for name, s in _sites {addr: s.ip, port: 443, region: name}]
}]
