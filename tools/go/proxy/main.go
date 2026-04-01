// Curahee SOCKS5 Proxy — lightweight forward proxy for stealth pentesting.
//
// All outbound recon/scan traffic routes through this proxy, so the target
// only sees the proxy's egress IP (ngrok, VPS, etc.) instead of your real IP.
//
// Usage: proxy [-port 1080] [-upstream socks5://host:port] [-verbose]
//
// Supports:
//   - SOCKS5 CONNECT (TCP tunneling)
//   - Optional upstream chaining (route through another SOCKS5 proxy)
//   - No authentication (local use only, bind to 127.0.0.1)

package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

var (
	listenPort = flag.Int("port", 1080, "SOCKS5 listen port")
	verbose    = flag.Bool("verbose", false, "Log all connections")
	upstream   = flag.String("upstream", "", "Upstream SOCKS5 proxy (e.g. socks5://host:port)")
)

func main() {
	flag.Parse()

	addr := fmt.Sprintf("127.0.0.1:%d", *listenPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", addr, err)
	}
	log.Printf("SOCKS5 proxy listening on %s", addr)
	if *upstream != "" {
		log.Printf("Chaining through upstream: %s", *upstream)
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}
		go handleConnection(conn)
	}
}

func handleConnection(conn net.Conn) {
	defer conn.Close()

	// SOCKS5 handshake: client sends version + auth methods
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n < 2 {
		return
	}

	// Version must be 5
	if buf[0] != 0x05 {
		return
	}

	// Reply: SOCKS5, no authentication required
	conn.Write([]byte{0x05, 0x00})

	// Read connect request
	n, err = conn.Read(buf)
	if err != nil || n < 7 {
		return
	}

	// buf[0] = version (0x05)
	// buf[1] = command (0x01 = CONNECT)
	// buf[2] = reserved
	// buf[3] = address type
	if buf[1] != 0x01 {
		// Only CONNECT supported
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var targetAddr string
	var targetPort uint16

	switch buf[3] {
	case 0x01: // IPv4
		if n < 10 {
			return
		}
		targetAddr = fmt.Sprintf("%d.%d.%d.%d", buf[4], buf[5], buf[6], buf[7])
		targetPort = uint16(buf[8])<<8 | uint16(buf[9])
	case 0x03: // Domain name
		domainLen := int(buf[4])
		if n < 5+domainLen+2 {
			return
		}
		targetAddr = string(buf[5 : 5+domainLen])
		targetPort = uint16(buf[5+domainLen])<<8 | uint16(buf[5+domainLen+1])
	case 0x04: // IPv6
		if n < 22 {
			return
		}
		ip := net.IP(buf[4:20])
		targetAddr = ip.String()
		targetPort = uint16(buf[20])<<8 | uint16(buf[21])
	default:
		conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	target := fmt.Sprintf("%s:%d", targetAddr, targetPort)

	if *verbose {
		log.Printf("CONNECT %s from %s", target, conn.RemoteAddr())
	}

	// Connect to target (or through upstream proxy)
	var remote net.Conn
	if *upstream != "" {
		remote, err = dialUpstream(*upstream, targetAddr, targetPort)
	} else {
		remote, err = net.DialTimeout("tcp", target, 10*time.Second)
	}

	if err != nil {
		if *verbose {
			log.Printf("CONNECT %s FAILED: %v", target, err)
		}
		conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	// Success response
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	// Bidirectional copy
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(remote, conn)
	}()
	go func() {
		defer wg.Done()
		io.Copy(conn, remote)
	}()
	wg.Wait()
}

// dialUpstream connects to a target through an upstream SOCKS5 proxy.
func dialUpstream(upstreamAddr, targetHost string, targetPort uint16) (net.Conn, error) {
	// Parse upstream address: strip "socks5://" prefix if present
	addr := upstreamAddr
	for _, prefix := range []string{"socks5://", "socks5h://", "socks://", "tcp://"} {
		if len(addr) > len(prefix) && addr[:len(prefix)] == prefix {
			addr = addr[len(prefix):]
			break
		}
	}

	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("upstream connect: %w", err)
	}

	// SOCKS5 handshake with upstream
	conn.Write([]byte{0x05, 0x01, 0x00}) // version 5, 1 method, no auth
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream handshake: %w", err)
	}

	// Build CONNECT request
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(targetHost))}
	req = append(req, []byte(targetHost)...)
	req = append(req, byte(targetPort>>8), byte(targetPort&0xff))
	conn.Write(req)

	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream connect response: %w", err)
	}
	if resp[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("upstream rejected: code %d", resp[1])
	}

	return conn, nil
}
