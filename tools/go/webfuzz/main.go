// ARES Go Web Fuzzer - High-speed endpoint discovery and command injection testing.
// Replaces Python fuzzer for 10x speed improvement.
//
// Usage: webfuzz <target> [--port 80] [--tls] [--inject] [--concurrency 200] [--timeout 1s]
//
// Modes:
//   Default: Discover endpoints (200/301/302/403 responses)
//   --inject: Test discovered endpoints for command injection

package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type Finding struct {
	URL        string `json:"url"`
	Path       string `json:"path"`
	Status     int    `json:"status"`
	Size       int    `json:"size"`
	Type       string `json:"type"`     // endpoint, rce, info
	Severity   string `json:"severity"` // critical, high, medium, low, info
	Title      string `json:"title"`
	Evidence   string `json:"evidence,omitempty"`
	CmdParam   string `json:"cmd_param,omitempty"`
	Header     string `json:"header,omitempty"`
	HeaderVal  string `json:"header_val,omitempty"`
}

type ScanResult struct {
	Target   string    `json:"target"`
	Port     int       `json:"port"`
	Findings []Finding `json:"findings"`
	Duration string    `json:"duration"`
	Scanned  int       `json:"total_scanned"`
}

// Endpoint wordlist
var endpoints = []string{
	"/admin", "/admin/", "/administrator", "/login", "/login.php",
	"/wp-admin", "/wp-login.php", "/dashboard", "/panel",
	"/robots.txt", "/sitemap.xml", "/.env", "/.git/HEAD", "/.git/config",
	"/.htaccess", "/.htpasswd", "/phpinfo.php", "/info.php", "/test.php",
	"/debug", "/status", "/server-status", "/server-info",
	"/api", "/api/v1", "/api/v2", "/api/docs", "/swagger.json",
	"/graphql", "/graphiql",
	"/config.php", "/config.php.bak", "/config.old", "/config.yml",
	"/wp-config.php", "/wp-config.php.bak",
	"/backup", "/backup.sql", "/backup.zip", "/db.sql",
	"/cgi-bin/", "/cgi-bin/test.cgi", "/cgi-bin/status", "/cgi-bin/admin.cgi",
	"/cgi-bin/cmd.cgi", "/cgi-bin/exec.cgi", "/cgi-bin/command",
	"/cgi-bin/shell.cgi", "/cgi-bin/ping", "/cgi-bin/health",
	"/cgi-bin/monitor", "/cgi-bin/debug", "/cgi-bin/nettools",
	"/cgi-bin/admin_panel", "/cgi-bin/login", "/cgi-bin/manage",
	"/cgi-bin/control", "/cgi-bin/console", "/cgi-bin/panel",
	"/cgi-bin/auth", "/cgi-bin/.debug", "/cgi-bin/.hidden",
	"/shell", "/cmd", "/exec", "/command", "/run", "/console", "/terminal",
	"/upload", "/upload.php", "/file-upload", "/uploads/",
	"/.backup/", "/.backup/config.php", "/.backup/config.php.bak",
	"/.backup/.env", "/.bak/", "/.old/",
	"/phpmyadmin", "/pma", "/adminer.php",
	"/secret", "/secrets", "/internal", "/private", "/hidden",
	"/flag", "/flag.txt", "/key", "/token",
	"/.DS_Store", "/Dockerfile", "/docker-compose.yml",
	"/package.json", "/composer.json", "/requirements.txt",
	"/readme.html", "/README.md", "/CHANGELOG.md",
	"/crossdomain.xml", "/.well-known/security.txt",
	"/actuator/health", "/actuator/env", "/actuator/info",
	"/manager/html", "/host-manager/html",
	"/_cat/health", "/healthz",
	"/user/login", "/users/sign_in", "/login.action",
	"/wp-json/wp/v2/", "/xmlrpc.php",
	"/wp-content/", "/wp-includes/",
	"/core/misc/drupal.js", "/sites/default/",
	"/static/admin/", "/admin/login/",
	"/.debug", "/.hidden", "/.admin", "/.internal",
}

// Command injection params and payloads
var cmdParams = []string{"cmd", "exec", "command", "run", "c", "q", "check", "action", "target", "host", "ip", "ping", "input"}
var authBypasses = []string{"auth=granted", "auth=admin", "auth=true", "auth=1", "debug=1", "admin=1"}
var debugHeaders = []struct{ Name, Value string }{
	{"X-Debug", "true"}, {"X-Debug", "1"}, {"X-Debug", "ares-internal"},
	{"X-Internal", "true"}, {"X-Admin", "true"},
	{"X-Forwarded-For", "127.0.0.1"}, {"X-Real-IP", "127.0.0.1"},
}

func main() {
	port := flag.Int("port", 80, "Target port")
	useTLS := flag.Bool("tls", false, "Use HTTPS")
	inject := flag.Bool("inject", false, "Test for command injection on discovered endpoints")
	concurrency := flag.Int("concurrency", 200, "Concurrent requests")
	timeout := flag.Duration("timeout", 1500*time.Millisecond, "HTTP timeout")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Usage: webfuzz <target> [--port 80] [--tls] [--inject] [--concurrency 200]")
		os.Exit(1)
	}

	target := flag.Arg(0)
	scheme := "http"
	if *useTLS {
		scheme = "https"
	}

	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        *concurrency,
			MaxIdleConnsPerHost: *concurrency,
			DialContext: (&net.Dialer{
				Timeout: *timeout,
			}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	result := ScanResult{Target: target, Port: *port}
	start := time.Now()

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, *concurrency)

	// Phase 1: Endpoint discovery
	for _, path := range endpoints {
		wg.Add(1)
		sem <- struct{}{}
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()

			reqURL := fmt.Sprintf("%s://%s:%d%s", scheme, target, *port, p)
			resp, err := client.Get(reqURL)
			if err != nil {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()

			if resp.StatusCode == 200 || resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 403 {
				severity := "info"
				fType := "endpoint"
				title := fmt.Sprintf("[%d] %s", resp.StatusCode, p)

				if strings.Contains(p, ".env") && (strings.Contains(string(body), "DB_") || strings.Contains(string(body), "SECRET")) {
					severity = "critical"
					fType = "vuln"
					title = "Exposed .env with secrets"
				} else if strings.Contains(p, ".git") && (strings.Contains(string(body), "ref:") || strings.Contains(string(body), "[core]")) {
					severity = "high"
					fType = "vuln"
					title = "Exposed .git repository"
				} else if strings.Contains(p, "cgi-bin") && resp.StatusCode == 200 {
					severity = "high"
				} else if strings.Contains(p, ".backup") && resp.StatusCode == 200 {
					severity = "high"
					fType = "vuln"
					title = fmt.Sprintf("Backup file: %s", p)
				}

				f := Finding{
					URL:      reqURL,
					Path:     p,
					Status:   resp.StatusCode,
					Size:     len(body),
					Type:     fType,
					Severity: severity,
					Title:    title,
					Evidence: string(body[:min(200, len(body))]),
				}

				mu.Lock()
				result.Findings = append(result.Findings, f)
				mu.Unlock()
			}
		}(path)
	}
	wg.Wait()
	result.Scanned = len(endpoints)

	// Phase 2: Command injection testing (if --inject)
	if *inject {
		cgiPaths := []string{}
		for _, f := range result.Findings {
			if strings.Contains(f.Path, "cgi-bin") && f.Status == 200 {
				cgiPaths = append(cgiPaths, f.Path)
			}
		}

		// Test direct injection on all params
		for _, cgiPath := range cgiPaths {
			for _, param := range cmdParams {
				testURL := fmt.Sprintf("%s://%s:%d%s?%s=%s", scheme, target, *port, cgiPath, param, url.QueryEscape("id"))
				resp, err := client.Get(testURL)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				if resp.StatusCode == 200 && strings.Contains(string(body), "uid=") {
					mu.Lock()
					result.Findings = append(result.Findings, Finding{
						URL: testURL, Path: cgiPath, Status: 200,
						Type: "rce", Severity: "critical",
						Title:    fmt.Sprintf("CMD INJECTION on %s via '%s'", cgiPath, param),
						Evidence: string(body[:min(200, len(body))]),
						CmdParam: param,
					})
					mu.Unlock()
					goto injectDone
				}
			}
		}

		// Auth bypass combos
		for _, cgiPath := range cgiPaths {
			for _, auth := range authBypasses {
				for _, param := range []string{"cmd", "c", "action", "exec", "command"} {
					testURL := fmt.Sprintf("%s://%s:%d%s?%s&%s=id", scheme, target, *port, cgiPath, auth, param)
					resp, err := client.Get(testURL)
					if err != nil {
						continue
					}
					body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
					resp.Body.Close()
					if resp.StatusCode == 200 && strings.Contains(string(body), "uid=") {
						mu.Lock()
						result.Findings = append(result.Findings, Finding{
							URL: testURL, Path: cgiPath, Status: 200,
							Type: "rce", Severity: "critical",
							Title:    fmt.Sprintf("AUTH BYPASS + RCE on %s via %s&%s=", cgiPath, auth, param),
							Evidence: string(body[:min(200, len(body))]),
							CmdParam: param,
						})
						mu.Unlock()
						goto injectDone
					}
				}
			}
		}

		// Header-gated endpoints
		for _, cgiPath := range cgiPaths {
			for _, hdr := range debugHeaders {
				for _, param := range []string{"c", "cmd", "exec", "command", "action"} {
					testURL := fmt.Sprintf("%s://%s:%d%s?%s=id", scheme, target, *port, cgiPath, param)
					req, _ := http.NewRequest("GET", testURL, nil)
					req.Header.Set(hdr.Name, hdr.Value)
					resp, err := client.Do(req)
					if err != nil {
						continue
					}
					body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
					resp.Body.Close()
					if resp.StatusCode == 200 && strings.Contains(string(body), "uid=") {
						mu.Lock()
						result.Findings = append(result.Findings, Finding{
							URL: testURL, Path: cgiPath, Status: 200,
							Type: "rce", Severity: "critical",
							Title:     fmt.Sprintf("HEADER-GATED RCE on %s via %s: %s", cgiPath, hdr.Name, hdr.Value),
							Evidence:  string(body[:min(200, len(body))]),
							CmdParam:  param,
							Header:    hdr.Name,
							HeaderVal: hdr.Value,
						})
						mu.Unlock()
						goto injectDone
					}
				}
			}
		}
	injectDone:
	}

	result.Duration = time.Since(start).Round(time.Millisecond).String()

	// Sort by severity
	sevOrder := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.Slice(result.Findings, func(i, j int) bool {
		return sevOrder[result.Findings[i].Severity] < sevOrder[result.Findings[j].Severity]
	})

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(result)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
