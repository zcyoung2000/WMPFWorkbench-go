//go:build darwin

package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"wmpfworkbench/internal/app"
	"wmpfworkbench/internal/config"
	"wmpfworkbench/internal/core"
)

func TestDarwinMCPRefusesNonLoopbackEvenForExplicitCLI(t *testing.T) {
	p, err := app.Resolve(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := core.New(p)
	defer svc.Close()
	svc.Config = config.New(filepath.Join(p.Data, "test-config.json"))
	svc.Account.Config = svc.Config
	if _, err := svc.Config.Update(context.Background(), map[string]any{
		"mcp_enabled": true, "mcp_bind": "0.0.0.0", "mcp_port": 18767, "mcp_token": "test-only",
	}); err != nil {
		t.Fatal(err)
	}
	err = serveMCP(context.Background(), svc, "http", 0)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("macOS HTTP MCP must reject external bind: %v", err)
	}
}
