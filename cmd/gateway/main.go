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
	devLocalAuth := flag.Bool("dev-local-auth", false, "Allow local administrator password and in-memory test tokens instead of OIDC")
	flag.Parse()
	if !loopback(*address) {
		return errors.New("the development management UI must bind a loopback IP address")
	}
	if !loopback(*mcpAddress) {
		return errors.New("the MCP endpoint (-mcp-listen) must bind a loopback IP address")
	}
	key := os.Getenv("MCP_GATEWAY_KEY")
	if key == "" {
		return errors.New("set MCP_GATEWAY_KEY")
	}
	opts, err := buildManagementOptions(*devLocalAuth, key)
	if err != nil {
		return err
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
	opts.MCPAddress = mcpListener.Addr().String()
	app, err := management.New(opts)
	if err != nil {
		_ = uiListener.Close()
		_ = mcpListener.Close()
		return err
	}
	defer app.Close()
	// Separate servers keep cookie/CSRF and bearer authentication apart.
	servers := []*http.Server{
		{Handler: app, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 135 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 * 1024},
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

func buildManagementOptions(devLocalAuth bool, key string) (management.Options, error) {
	path := os.Getenv("MCP_GATEWAY_DATABASE")
	if path == "" {
		path = "storage/management.sqlite"
	}
	opts := management.Options{
		DatabasePath:  path,
		EncryptionKey: key,
		AdminPassword: os.Getenv("MCP_GATEWAY_ADMIN_PASSWORD"),
		DevLocalAuth:  devLocalAuth,
		PublicMCPURL:  os.Getenv("MCP_GATEWAY_PUBLIC_MCP_URL"),
	}
	if devLocalAuth {
		if opts.AdminPassword == "" {
			return management.Options{}, errors.New("set MCP_GATEWAY_ADMIN_PASSWORD for -dev-local-auth")
		}
		return opts, nil
	}
	oidcOpts := &management.OIDCOptions{
		Issuer:       os.Getenv("MCP_GATEWAY_OIDC_ISSUER"),
		Audience:     os.Getenv("MCP_GATEWAY_OIDC_AUDIENCE"),
		ClientID:     os.Getenv("MCP_GATEWAY_OIDC_CLIENT_ID"),
		ClientSecret: os.Getenv("MCP_GATEWAY_OIDC_CLIENT_SECRET"),
		AdminRole:    os.Getenv("MCP_GATEWAY_OIDC_ADMIN_ROLE"),
		RolesClaim:   os.Getenv("MCP_GATEWAY_OIDC_ROLES_CLAIM"),
		Scope:        os.Getenv("MCP_GATEWAY_OIDC_SCOPE"),
		RedirectURL:  os.Getenv("MCP_GATEWAY_OIDC_REDIRECT_URL"),
		PublicMCPURL: os.Getenv("MCP_GATEWAY_PUBLIC_MCP_URL"),
	}
	if oidcOpts.Issuer != "" || oidcOpts.Audience != "" || oidcOpts.ClientID != "" || oidcOpts.ClientSecret != "" {
		if oidcOpts.Issuer == "" || oidcOpts.Audience == "" || oidcOpts.ClientID == "" || oidcOpts.ClientSecret == "" {
			return management.Options{}, errors.New("OIDC configuration requires MCP_GATEWAY_OIDC_ISSUER, MCP_GATEWAY_OIDC_AUDIENCE, MCP_GATEWAY_OIDC_CLIENT_ID, and MCP_GATEWAY_OIDC_CLIENT_SECRET")
		}
		opts.OIDC = oidcOpts
	}
	return opts, nil
}
