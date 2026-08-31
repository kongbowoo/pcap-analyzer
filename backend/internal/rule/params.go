package rule

// Params 承载全部 9 类规则的可调参数，第一版使用内置默认值。
type Params struct {
	PortScan   PortScanParams   `json:"port_scan"`
	HostDisco  HostDiscoParams  `json:"host_discovery"`
	SYNFlood   SYNFloodParams   `json:"syn_flood"`
	SQLi       PatternParams    `json:"sql_injection"`
	XSS        PatternParams    `json:"xss"`
	BruteForce BruteForceParams `json:"brute_force"`
	DNSTunnel  DNSTunnelParams  `json:"dns_tunnel"`
	ARPSpoof   ARPSpoofParams   `json:"arp_spoofing"`
	SensLeak   SensLeakParams   `json:"sensitive_leak"`
}

type PortScanParams struct {
	WindowSec int64 `json:"window_sec"`
	MinPorts  int64 `json:"min_ports"`
}

type HostDiscoParams struct {
	WindowSec int64 `json:"window_sec"`
	MinHosts  int64 `json:"min_hosts"`
}

type SYNFloodParams struct {
	WindowSec      int64   `json:"window_sec"`
	MinSYN         int64   `json:"min_syn"`
	MaxHandshakeR  float64 `json:"max_handshake_ratio"`
}

type PatternParams struct {
	Patterns []string `json:"patterns"`
}

type BruteForceParams struct {
	WindowSec    int64  `json:"window_sec"`
	MinFailures  int64  `json:"min_failures"`
	LoginPathRe  string `json:"login_path_regex"`
}

type DNSTunnelParams struct {
	MaxNameLen      int     `json:"max_name_len"`
	MaxLabelLen     int     `json:"max_label_len"`
	MinEntropy      float64 `json:"min_entropy"`
	QueriesPerMin   int64   `json:"queries_per_min"`
}

type ARPSpoofParams struct {
	MaxIPsPerMAC int `json:"max_ips_per_mac"`
}

type SensLeakParams struct {
	Patterns []string `json:"patterns"`
}

func DefaultParams() Params {
	return Params{
		PortScan:  PortScanParams{WindowSec: 60, MinPorts: 100},
		HostDisco: HostDiscoParams{WindowSec: 60, MinHosts: 50},
		SYNFlood:  SYNFloodParams{WindowSec: 10, MinSYN: 1000, MaxHandshakeR: 0.5},
		SQLi:      PatternParams{Patterns: defaultSQLiPatterns()},
		XSS:       PatternParams{Patterns: defaultXSSPatterns()},
		BruteForce: BruteForceParams{
			WindowSec: 300, MinFailures: 10,
			LoginPathRe: `(?i)(login|logon|signin|sign-in|auth|password|passwd|session)`,
		},
		DNSTunnel: DNSTunnelParams{
			MaxNameLen: 60, MaxLabelLen: 30,
			MinEntropy: 3.5, QueriesPerMin: 100,
		},
		ARPSpoof: ARPSpoofParams{MaxIPsPerMAC: 2},
		SensLeak: SensLeakParams{Patterns: defaultSensLeakPatterns()},
	}
}
