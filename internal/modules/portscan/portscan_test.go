package portscan

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

func TestPortScanConfigurablePorts(t *testing.T) {
	// Spin up a temporary local TCP listener on a random port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on local port: %v", err)
	}
	defer ln.Close()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("failed to split host port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("failed to parse port: %v", err)
	}

	// Channel to accept connections to avoid blocking the listener
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	// Configure the module to only scan this specific port
	m := &PortscanModule{
		Ports: []int{port},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	results, err := m.Run(ctx, "http://127.0.0.1")
	if err != nil {
		t.Fatalf("portscan module Run failed: %v", err)
	}

	// Verify that it scanned and found the port
	found := false
	for _, r := range results {
		if r.Severity == findings.SeverityUnknown && r.Title == "open TCP port found" {
			expectedEvidence := fmt.Sprintf("port %d/tcp open", port)
			if r.Evidence == expectedEvidence {
				found = true
				break
			}
		}
	}

	if !found {
		t.Errorf("expected to find open TCP port %d, but results were: %+v", port, results)
	}
}
