package main_test

// Acceptance test for docs/specs/gateway-connection.md criterion 11: the MCP
// endpoint has its own loopback listener, -mcp-listen, default
// 127.0.0.1:8081, and a non-loopback MCP address is refused at start-up.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func gcBuildGateway(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "gateway")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", out, ".")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/gateway: %v\n%s", err, output)
	}
	return out
}

// gcRunGateway runs the gateway with an explicit synthetic environment and
// kills it after a timeout. It reports the exit code (-1 when killed).
func gcRunGateway(t *testing.T, binary string, args ...string) (int, string) {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	password := make([]byte, 24)
	_, _ = rand.Read(password)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	dir := t.TempDir()
	cmd.Dir = dir
	cmd.Env = []string{
		"MCP_GATEWAY_KEY=base64:" + base64.StdEncoding.EncodeToString(key),
		"MCP_GATEWAY_ADMIN_PASSWORD=" + base64.RawURLEncoding.EncodeToString(password),
		"MCP_GATEWAY_DATABASE=" + filepath.Join(dir, "management.sqlite"),
		"SystemRoot=" + os.Getenv("SystemRoot"), "TEMP=" + dir, "TMP=" + dir, "TMPDIR=" + dir,
	}
	cmd.WaitDelay = 2 * time.Second
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	if ctx.Err() != nil {
		return -1, output.String()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), output.String()
	}
	if err != nil {
		t.Fatalf("run gateway: %v", err)
	}
	return 0, output.String()
}

func TestGatewayConnectionMCPListener(t *testing.T) {
	binary := gcBuildGateway(t)
	t.Run("flag defaults to loopback 8081", func(t *testing.T) {
		_, output := gcRunGateway(t, binary, "-h")
		if !strings.Contains(output, "-mcp-listen") {
			t.Fatal("cmd/gateway has no -mcp-listen flag (spec gateway-connection criterion 11)")
		}
		if !strings.Contains(output, "127.0.0.1:8081") {
			t.Error("-mcp-listen does not default to 127.0.0.1:8081")
		}
	})
	for _, address := range []string{"0.0.0.0:8081", "[::]:8081", "192.0.2.1:8081"} {
		t.Run("refuses "+address, func(t *testing.T) {
			code, output := gcRunGateway(t, binary, "-listen", "127.0.0.1:0", "-mcp-listen", address)
			if strings.Contains(output, "flag provided but not defined") {
				t.Fatal("cmd/gateway has no -mcp-listen flag (spec gateway-connection criterion 11)")
			}
			if code == -1 {
				t.Fatalf("gateway kept running with non-loopback MCP address %s", address)
			}
			if code == 0 {
				t.Errorf("gateway accepted non-loopback MCP address %s", address)
			}
			lower := strings.ToLower(output)
			if !strings.Contains(lower, "loopback") || !strings.Contains(lower, "mcp") {
				t.Errorf("refusal for %s does not explain the MCP loopback requirement", address)
			}
		})
	}
}
