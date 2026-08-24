package portscan

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

type PortscanModule struct {
	Ports []int // if provided, overrides commonPorts
}

func (m *PortscanModule) Name() string {
	return "portscan"
}

// commonPorts is a top pentest ports list covering web, auth, DB, cache, and admin services (30 ports).
var commonPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 1433, 1521, 2049,
	3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 8888,
	9000, 9200, 11211, 27017,
}

const (
	maxConcurrency = 20              // worker pool size — section 4.4
	dialTimeout    = 2 * time.Second // per-connection timeout
	perHostDelay   = 30 * time.Millisecond // crude per-host rate limit — section 4.4
)

// portTask is one unit of work: a single port to check on the target host.
type portTask struct {
	port int
}

// portResult carries one task's outcome through the fan-in channel.
type portResult struct {
	port   int
	open   bool
	banner string
	err    error
}

func (m *PortscanModule) Run(ctx context.Context, target string) ([]findings.Finding, error) {
	host := extractHost(target)
	if host == "" {
		return nil, fmt.Errorf("portscan: could not determine host from target %q", target)
	}

	portsToScan := m.Ports
	if len(portsToScan) == 0 {
		portsToScan = commonPorts
	}

	taskCh := make(chan portTask)
	resultCh := make(chan portResult)

	var wg sync.WaitGroup
	for i := 0; i < maxConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range taskCh {
				resultCh <- scanPort(ctx, host, task.port)
				// Per-host rate limit: a small deliberate delay between
				// each worker's connections, so 20 concurrent workers
				// don't translate into an unthrottled connection flood
				// against a single host.
				select {
				case <-time.After(perHostDelay):
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	go func() {
		defer close(taskCh)
		for _, p := range portsToScan {
			select {
			case taskCh <- portTask{port: p}:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(resultCh)
	}()

	now := time.Now()
	var out []findings.Finding
	var openPorts []int

	for res := range resultCh {
		if res.err != nil {
			continue // closed/filtered port, not a finding-worthy event
		}
		if res.open {
			openPorts = append(openPorts, res.port)
			evidence := fmt.Sprintf("port %d/tcp open", res.port)
			if res.banner != "" {
				evidence += fmt.Sprintf(", banner: %q", res.banner)
			}
			out = append(out, findings.Finding{
				ID:        fmt.Sprintf("portscan-%d", res.port),
				Module:    "portscan",
				Target:    host,
				Severity:  findings.SeverityUnknown,
				Title:     "open TCP port found",
				Evidence:  evidence,
				Port:      fmt.Sprintf("%d", res.port),
				Timestamp: now,
			})
		}
	}

	if len(openPorts) == 0 {
		out = append(out, findings.Finding{
			ID:        "portscan-none-open",
			Module:    "portscan",
			Target:    host,
			Severity:  findings.SeverityUnknown,
			Title:     "no open ports found in scanned set",
			Evidence:  fmt.Sprintf("checked %d ports", len(portsToScan)),
			Timestamp: now,
		})
	}

	return out, nil
}

func scanPort(ctx context.Context, host string, port int) portResult {
	d := net.Dialer{Timeout: dialTimeout}
	addr := fmt.Sprintf("%s:%d", host, port)

	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return portResult{port: port, open: false, err: err}
	}
	defer conn.Close()

	banner := grabBanner(conn)
	return portResult{port: port, open: true, banner: banner}
}

// grabBanner attempts a quick, best-effort read of whatever the service
// sends first. Many services (SSH, FTP, SMTP) greet immediately; HTTP
// services typically won't say anything until spoken to, so an empty
// banner there is normal, not an error.
func grabBanner(conn net.Conn) string {
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	return strings.TrimSpace(string(buf[:n]))
}

func extractHost(target string) string {
	if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return target
}