// Curahee Fast Port Scanner
// Scans all 65535 ports with high concurrency using goroutines.
// Outputs JSON for easy parsing by the AI agent.
//
// Usage: portscan <target> [--top N] [--all] [--timeout 2s] [--concurrency 500]

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type PortResult struct {
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

type ScanResult struct {
	Target      string       `json:"target"`
	IP          string       `json:"ip"`
	OpenPorts   []PortResult `json:"open_ports"`
	TotalScanned int         `json:"total_scanned"`
	Duration    string       `json:"duration"`
	Error       string       `json:"error,omitempty"`
}

// Common port-to-service mapping
var commonServices = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
	143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
	587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 1723: "pptp", 2222: "alt-ssh",
	3000: "dev-http", 3306: "mysql", 3389: "rdp", 5000: "dev-http",
	5432: "postgresql", 5601: "kibana", 5900: "vnc", 5985: "winrm",
	6379: "redis", 6443: "k8s-api", 8000: "http-alt", 8080: "http-proxy",
	8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
	9090: "prometheus", 9200: "elasticsearch", 11211: "memcached",
	27017: "mongodb",
}

func getService(port int) string {
	if s, ok := commonServices[port]; ok {
		return s
	}
	return "unknown"
}

func grabBanner(target string, port int, timeout time.Duration) string {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", target, port), timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))

	// Send HTTP probe for web ports
	if port == 80 || port == 443 || port == 8080 || port == 8443 || port == 3000 || port == 5000 || port == 8000 || port == 8888 || port == 9090 {
		fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", target)
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}

	banner := strings.TrimSpace(string(buf[:n]))
	// Clean up non-printable chars
	clean := make([]byte, 0, len(banner))
	for _, b := range []byte(banner) {
		if b >= 32 && b < 127 {
			clean = append(clean, b)
		} else if b == '\n' || b == '\r' {
			clean = append(clean, ' ')
		}
	}
	result := string(clean)
	if len(result) > 200 {
		result = result[:200]
	}
	return result
}

// dialFunc is the connection function — either direct or through SOCKS5 proxy
var dialFunc func(addr string, timeout time.Duration) (net.Conn, error)

func directDial(addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("tcp", addr, timeout)
}

// socks5Dial connects through a SOCKS5 proxy — standalone, no external deps
func makeSocks5Dialer(proxyHost string) func(string, time.Duration) (net.Conn, error) {
	return func(addr string, timeout time.Duration) (net.Conn, error) {
		// Connect to SOCKS5 proxy
		conn, err := net.DialTimeout("tcp", proxyHost, timeout)
		if err != nil {
			return nil, err
		}

		// SOCKS5 handshake: version 5, 1 auth method (no auth)
		conn.SetDeadline(time.Now().Add(timeout))
		conn.Write([]byte{0x05, 0x01, 0x00})
		buf := make([]byte, 2)
		if _, err := conn.Read(buf); err != nil {
			conn.Close()
			return nil, err
		}

		// Parse target host:port
		host, portStr, _ := net.SplitHostPort(addr)
		portNum := 0
		fmt.Sscanf(portStr, "%d", &portNum)

		// CONNECT request: version, connect cmd, reserved, domain type
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, []byte(host)...)
		req = append(req, byte(portNum>>8), byte(portNum&0xff))
		conn.Write(req)

		// Read response
		resp := make([]byte, 10)
		if _, err := conn.Read(resp); err != nil {
			conn.Close()
			return nil, err
		}
		if resp[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("socks5 rejected: code %d", resp[1])
		}

		conn.SetDeadline(time.Time{}) // clear deadline
		return conn, nil
	}
}

func scanPort(ctx context.Context, target string, port int, timeout time.Duration) *PortResult {
	select {
	case <-ctx.Done():
		return nil
	default:
	}

	addr := fmt.Sprintf("%s:%d", target, port)
	conn, err := dialFunc(addr, timeout)
	if err != nil {
		return nil
	}
	conn.Close()

	return &PortResult{
		Port:    port,
		State:   "open",
		Service: getService(port),
	}
}

func main() {
	topN := flag.Int("top", 0, "Scan top N common ports (default: top 1000)")
	all := flag.Bool("all", false, "Scan all 65535 ports")
	timeout := flag.Duration("timeout", 2*time.Second, "Connection timeout per port")
	concurrency := flag.Int("concurrency", 500, "Number of concurrent goroutines")
	banners := flag.Bool("banners", false, "Grab service banners (slower)")
	proxyAddr := flag.String("proxy", "", "SOCKS5 proxy (e.g. socks5h://127.0.0.1:1080)")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "Usage: portscan <target> [--top N] [--all] [--timeout 2s] [--concurrency 500] [--banners] [--proxy socks5h://host:port]\n")
		os.Exit(1)
	}

	// Set up dialer — direct or through SOCKS5 proxy
	if *proxyAddr != "" {
		// Strip protocol prefix
		phost := *proxyAddr
		for _, prefix := range []string{"socks5h://", "socks5://", "socks://", "tcp://"} {
			if len(phost) > len(prefix) && phost[:len(prefix)] == prefix {
				phost = phost[len(prefix):]
				break
			}
		}
		dialFunc = makeSocks5Dialer(phost)
		fmt.Fprintf(os.Stderr, "[stealth] Routing through SOCKS5 proxy: %s\n", phost)
	} else {
		dialFunc = directDial
	}

	target := flag.Arg(0)

	// Resolve target — force IPv4 to avoid IPv6 timeout issues
	resolvedIP := target
	ip4, err := net.ResolveIPAddr("ip4", target)
	if err == nil {
		resolvedIP = ip4.String()
	} else {
		// Fallback: try LookupHost and pick first IPv4
		ips, err2 := net.LookupHost(target)
		if err2 == nil {
			for _, ip := range ips {
				if net.ParseIP(ip) != nil && net.ParseIP(ip).To4() != nil {
					resolvedIP = ip
					break
				}
			}
		}
	}

	// Build port list
	var ports []int
	if *all {
		ports = make([]int, 65535)
		for i := range ports {
			ports[i] = i + 1
		}
	} else if *topN > 0 {
		ports = topPorts(*topN)
	} else {
		// Default: top 1000
		ports = topPorts(1000)
	}

	result := ScanResult{
		Target:       target,
		IP:           resolvedIP,
		TotalScanned: len(ports),
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Scan with worker pool
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, *concurrency)

	for _, port := range ports {
		wg.Add(1)
		sem <- struct{}{} // acquire
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }() // release

			r := scanPort(ctx, resolvedIP, p, *timeout)
			if r != nil {
				if *banners {
					r.Banner = grabBanner(resolvedIP, p, *timeout)
				}
				mu.Lock()
				result.OpenPorts = append(result.OpenPorts, *r)
				mu.Unlock()
			}
		}(port)
	}

	wg.Wait()
	result.Duration = time.Since(start).Round(time.Millisecond).String()

	// Sort by port number
	sort.Slice(result.OpenPorts, func(i, j int) bool {
		return result.OpenPorts[i].Port < result.OpenPorts[j].Port
	})

	// Output JSON
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(result)
}

// topPorts returns the most commonly open ports
func topPorts(n int) []int {
	// Ordered by frequency of being open (based on nmap's top ports data)
	all := []int{
		80, 443, 22, 21, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080,
		1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113,
		81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554,
		26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631,
		631, 49153, 8081, 2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000,
		513, 990, 5357, 427, 49156, 543, 544, 5101, 144, 7, 389, 8009, 3128,
		444, 9999, 5009, 7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051,
		6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37, 1000, 3001,
		5001, 82, 10010, 1030, 9090, 2107, 1024, 2103, 6004, 1801, 5050, 19,
		8031, 1041, 255, 2967, 1049, 1048, 1053, 1054, 1056, 1058, 1059, 1064,
		1065, 1066, 1069, 1071, 1074, 1080, 1234, 1022, 1035, 1036, 1037, 1038,
		1039, 1040, 1042, 1043, 1044, 1045, 1046, 1047, 1050, 1051, 1052, 1055,
		1057, 1060, 1061, 1062, 1063, 1067, 1068, 1070, 1072, 1073, 1075, 1076,
		1077, 1078, 1079, 1081, 1082, 1083, 1084, 1085, 1086, 1087, 1088, 1089,
		1090, 1091, 1092, 1093, 1094, 1095, 1096, 1097, 1098, 1099, 1100, 1102,
		1104, 1105, 1106, 1107, 1108, 1110, 1111, 1112, 1113, 1114, 1117, 1119,
		1121, 1122, 1131, 1138, 1151, 1152, 1154, 1163, 1164, 1165, 1166, 1169,
		1174, 1175, 1183, 1185, 1186, 1187, 1192, 1198, 1199, 1201, 1213, 1216,
		1217, 1218, 1233, 1236, 1244, 1247, 1248, 1259, 1271, 1272, 1277, 1287,
		1296, 1300, 1301, 1309, 1310, 1311, 1322, 1328, 1334, 1352, 1417, 1434,
		1443, 1455, 1461, 1494, 1500, 1501, 1503, 1521, 1524, 1533, 1556, 1580,
		1583, 1594, 1600, 1641, 1658, 1666, 1687, 1688, 1700, 1717, 1718, 1719,
		1721, 1782, 1783, 1801, 1805, 1812, 1839, 1840, 1862, 1863, 1864, 1875,
		1914, 1935, 1947, 1971, 1972, 1974, 1984, 1998, 1999, 2002, 2003, 2004,
		2005, 2006, 2007, 2008, 2009, 2010, 2013, 2020, 2021, 2022, 2030, 2033,
		2034, 2035, 2038, 2040, 2041, 2042, 2043, 2045, 2046, 2047, 2048, 2065,
		2068, 2099, 2100, 2103, 2105, 2106, 2111, 2119, 2121, 2126, 2135, 2144,
		2160, 2161, 2170, 2179, 2190, 2191, 2196, 2200, 2222, 2251, 2260, 2288,
		2301, 2323, 2366, 2381, 2382, 2383, 2393, 2394, 2399, 2401, 2492, 2500,
		2522, 2525, 2557, 2601, 2602, 2604, 2605, 2607, 2608, 2638, 2701, 2702,
		2710, 2717, 2718, 2725, 2800, 2809, 2811, 2869, 2875, 2909, 2910, 2920,
		2967, 2968, 2998, 3000, 3001, 3003, 3005, 3006, 3007, 3011, 3013, 3017,
		5601, 6379, 8082, 8083, 8084, 8085, 8922, 8929, 9000, 9001, 9200,
		11211, 27017, 50051, 1099,
	}
	if n >= len(all) {
		return all
	}
	return all[:n]
}
