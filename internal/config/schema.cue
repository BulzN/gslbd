// Schema of the gslbd configuration. gslbd embeds this file and validates
// every configuration against #Config, YAML or CUE alike, before applying
// defaults and checking cross-references (zones, checks, regions) in Go.
//
// Operators can validate without gslbd:
//   cue vet -d '#Config' internal/config/schema.cue gslb.yaml
// or write the configuration in CUE (see examples/gslb.cue) and let
// comprehensions generate many similar domains.
//
// Definitions are closed: an unknown or misspelled key is an error.
package gslb

import (
	"net"
	"strings"
)

// A domain name as written by operators. gslbd lower-cases it and drops a
// trailing dot. RFC 1035 2.3.4: labels of 1..63 octets, names <= 253.
#Name: string & =~"^[A-Za-z0-9_-]{1,63}(\\.[A-Za-z0-9_-]{1,63})*\\.?$" & strings.MaxRunes(254)

// A Go duration, e.g. "250ms", "2s", "1h30m".
#Duration: string & =~"^([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$"

// RFC 2181 section 8: a TTL is an unsigned 32-bit number whose most
// significant bit must be zero.
#TTL: int & >=0 & <=2147483647

#Port: int & >=0 & <=65535

#Config: {
	listen?: {
		dns?: [...string]
		admin?: string
	}
	dns?: {
		// RFC 9715 R3: keep UDP responses at or under 1400 octets.
		max_udp_size?:  int & >=512 & <=1400
		// The same for a client without a valid DNS cookie, whose address may
		// be forged. 0: no difference.
		max_udp_size_without_cookie?: 0 | (int & >=128 & <=1400)
		max_tcp_conns?: int & >=1
		// RFC 9210 4.5 suggests 150 total, 25 per source, 10 s idle.
		max_tcp_conns_per_source?: int & >=1
		tcp_idle_timeout?:         #Duration
		// Drop UDP queries older than this in the socket buffer (Linux).
		shed_after?: #Duration
		// RFC 5001 name server identifier, sent only when a query asks for it.
		// Empty: never sent (RFC 5001 3.1 advises against leaking host names).
		nsid?: string & strings.MaxRunes(64)
		// RFC 9018 cookie secret, 128 bits in hex. Share it across anycast
		// instances so a client's server cookie stays valid on any of them.
		// Empty: a random secret per process.
		cookie_secret?:          "" | =~"^[0-9a-fA-F]{32}$"
		cookie_secret_previous?: "" | =~"^[0-9a-fA-F]{32}$"
	}
	health?: {
		max_in_flight?: int & >=1
		startup_wait?:  #Duration
		peers?: [...string & =~"^https?://"]
		// Take over the overrides set on the peers. Needs the same admin
		// token, of at least 32 characters, on every node.
		share_overrides?: bool
	}
	telemetry?: {
		otlp_endpoint?:   "" | =~"^https?://"
		export_interval?: #Duration
	}
	anycast?: {
		// The DNS service addresses to announce through the host's BGP daemon.
		prefixes: [...net.IPCIDR]
		table?:    int & >=1 & <=4294967295
		interval?: #Duration
	}
	dnstap?: {
		// A unix socket path, or host:port over TCP.
		address?:  string
		identity?: string & strings.MaxRunes(255)
	}
	rate_limit?: {
		responses_per_second?: number & >=0
		window?:               #Duration
		slip?:                 int & >=0 & <=10
		ipv4_prefix?:          int & >=8 & <=32
		ipv6_prefix?:          int & >=16 & <=128
		table_size?:           int & >=64 & <=4194304
		exempt?: [...net.IPCIDR]
	}
	xdp?: {
		interface?:          string
		mode?:               "auto" | "native" | "generic"
		queries_per_second?: number & >0
		burst?:              #Duration
		ipv4_prefix?:        int & >=8 & <=32
		ipv6_prefix?:        int & >=16 & <=128
		table_size?:         int & >=1024 & <=16777216
		exempt?: [...net.IPCIDR]
		unverified_queries_per_second_per_cpu?: number & >=0
		bypass?:                                bool
	}
	lifecycle?: {
		shutdown_delay?: #Duration
		watch_interval?: #Duration
		pins_file?:      string
		admin_token?:    string
		admin_name?:     string & strings.MaxRunes(64)
	}
	zones: [#Zone, ...#Zone]
	checks?: [string]: #Check
	topology?: [string]: #Region
	geoip?: {
		// An MMDB file: MaxMind, IPinfo, or your own with a region field.
		database?: string
	}
	domains?: [...#Domain]
	records?: [...#Record]
}

#Zone: {
	name: #Name
	ttl?: #TTL
	// RFC 2182 (BCP 16): at least two name servers, on different networks.
	ns: [#Name, ...#Name]
	hostmaster?: #Name
	serial?:     int & >=0 & <=4294967295
	refresh?:    #TTL
	retry?:      #TTL
	expire?:     #TTL
	minimum?:    #TTL
	dnssec?: {
		keys: [string, ...string]
		signature_validity?: #Duration
		signature_refresh?:  #Duration
		inception_offset?:   #Duration
		dnskey_ttl?:         #TTL
		remove_ds?:          bool
		csync?:              bool
	}
	// RFC 9567 agent domain: where resolvers report errors with this zone.
	error_reports?: #Name
}

#Check: {
	type:  "tcp" | "udp" | "http" | "https" | "dns"
	port?: #Port
	// tcp, udp: written after connecting, or as the datagram.
	send?: string & strings.MaxRunes(1024)
	// dns: the question; a record of this name and type must exist.
	query?: #Name
	qtype?: =~"^[A-Za-z0-9]+$"
	path?: =~"^/"
	host?: string
	// A status or a status range, e.g. 200 or "200-299".
	expect?:          (int & >=100 & <=599) | =~"^[1-5][0-9]{2}(-[1-5][0-9]{2})?$"
	interval?:        #Duration
	fast_interval?:   #Duration
	timeout?:         #Duration
	expect_body?:     string & !=""
	rise?:            int & >=1
	fall?:            int & >=1
	detector?:        "consecutive" | "cusum"
	healthy_loss?:    number & >0 & <1
	failed_loss?:     number & >0 & <1
	false_down_every?: #Duration
	tls_skip_verify?: bool
}

#Region: {
	networks?: [...net.IPCIDR]
	countries?: [...=~"^[A-Za-z]{2}$"]
	continents?: [...=~"^(?i)(AF|AN|AS|EU|NA|OC|SA)$"]
	fallback?: [...string]
}

// One RRset of ordinary data. An entry of data is what follows the type in a
// zone file, with every name in full.
#Record: {
	name: #Name
	type: =~"^[A-Za-z0-9-]+$"
	ttl?: #TTL
	data: [string & !="", ...string & !=""]
}

#Domain: {
	name:          #Name
	ttl?:          #TTL
	max_answers?:  int & >=1 & <=16
	on_all_down?:  "fail_open" | "servfail"
	affinity?:     "" | "client"
	up_threshold?: number & >=0 & <=1
	rampup?:       #Duration
	warmup?:       number & >=0 & <=0.5
	check?:        string
	backends: [#Backend, ...#Backend]
}

#Backend: {
	addr:      net.IP
	port?:     #Port
	weight?:   int & >=0 & <=1000000
	priority?: int & >=0 & <=4294967295
	region?:   string
}
