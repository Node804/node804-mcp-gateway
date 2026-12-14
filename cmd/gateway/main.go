// Gateway's management UI and MCP endpoint are intentionally limited to loopback.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Node804/mcp-gateway/internal/management"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "MCP Gateway:", err)
		os.Exit(1)
	}
}
func loopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && net.ParseIP(host).IsLoopback()
}
func run() error {
	address := flag.String("listen", "127.0.0.1:8080", "Loopback address for the local management UI")
	mcpAddress := flag.String("mcp-listen", "127.0.0.1:8081", "Loopback address for the MCP endpoint (bearer tokens only)")
	flag.Parse()
	if !loopback(*address) {
		return errors.New("the development management UI must bind a loopback IP address")
	}
	if !loopback(*mcpAddress) {
		return errors.New("the MCP endpoint (-mcp-listen) must bind a loopback IP address")
	}
	key := os.Getenv("MCP_GATEWAY_KEY")
	password := os.Getenv("MCP_GATEWAY_ADMIN_PASSWORD")
	if key == "" || password == "" {
		return errors.New("set MCP_GATEWAY_KEY and MCP_GATEWAY_ADMIN_PASSWORD, or run ./scripts/start-ui.ps1")
	}
	path := os.Getenv("MCP_GATEWAY_DATABASE")
	if path == "" {
		path = "storage/management.sqlite"
	}
	uiListener, err := net.Listen("tcp", *address)
	if err != nil {
		return err
	}
	mcpListener, err := net.Listen("tcp", *mcpAddress)
	if err != nil {
		_ = uiListener.Close()
		return err
	}
	app, err := management.New(management.Options{DatabasePath: path, EncryptionKey: key, AdminPassword: password, MCPAddress: mcpListener.Addr().String()})
	if err != nil {
		_ = uiListener.Close()
		_ = mcpListener.Close()
		return err
	}
	defer app.Close()
	// Separate servers keep cookie/CSRF and bearer authentication apart.
	servers := []*http.Server{
		{Handler: app, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 * 1024},
		{Handler: app.MCP(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 * 1024},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 2)
	for i, listener := range []net.Listener{uiListener, mcpListener} {
		go func() { done <- servers[i].Serve(listener) }()
	}
	fmt.Printf("MCP Gateway management UI: http://%s\nMCP endpoint: http://%s/mcp/{server-id}\nLocal development only. Press Ctrl+C to stop.\n", uiListener.Addr(), mcpListener.Addr())
	var result error
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			result = err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			if result == nil {
				result = err
			}
		}
	}
	return result
}
