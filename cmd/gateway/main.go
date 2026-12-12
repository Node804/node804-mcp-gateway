// Gateway's first management surface is intentionally limited to loopback.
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
		fmt.Fprintln(os.Stderr, "Management UI:", err)
		os.Exit(1)
	}
}
func run() error {
	address := flag.String("listen", "127.0.0.1:8080", "Loopback address for the local management UI")
	flag.Parse()
	host, _, err := net.SplitHostPort(*address)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("the development management UI must bind a loopback IP address")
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
	app, err := management.New(management.Options{DatabasePath: path, EncryptionKey: key, AdminPassword: password})
	if err != nil {
		return err
	}
	defer app.Close()
	listener, err := net.Listen("tcp", *address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: app, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 * 1024}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	fmt.Printf("MCP Gateway management UI: http://%s\nLocal development only. Press Ctrl+C to stop.\n", listener.Addr())
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
	}
	return nil
}
