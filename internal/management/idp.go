package management

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

type idpView struct {
	Issuer, Audience, ClientID, AdminRole, RolesClaim, Scope, RedirectURL, PublicMCPURL string
	SecretConfigured, Locked, Active                                                    bool
}

func validatePublicMCPURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("Enter a valid Public MCP URL without query or fragment.")
	}
	if u.Scheme == "https" {
		return raw, nil
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host == "localhost" {
			return raw, nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return raw, nil
		}
	}
	return "", errors.New("Public MCP URL must use HTTPS (or loopback HTTP for local testing).")
}

func validateIssuerURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("Enter a valid issuer URL.")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("Issuer URL must use HTTPS (or loopback HTTP for local testing).")
}

func (a *App) idpPage(w http.ResponseWriter, r *http.Request, message string, status int) {
	v := idpView{AdminRole: "mcp-admin", RolesClaim: "roles", Scope: "mcp:tools", Locked: a.oidcLocked}
	if cur := a.oidc.Load(); cur != nil {
		v = viewFromOIDC(cur.opts, a.oidcLocked, true)
	} else if saved, ok, err := a.repo.getIDP(); err == nil && ok {
		v = viewFromOIDC(saved, false, false)
	}
	a.render(w, r, pageData{
		Page:     "idp",
		Title:    "Identity provider",
		Subtitle: "Configure OIDC sign-in and MCP OAuth 2.0 token verification.",
		IDP:      v,
		Error:    message,
	}, status)
}

func viewFromOIDC(o OIDCOptions, locked, active bool) idpView {
	v := idpView{
		Issuer: o.Issuer, Audience: o.Audience, ClientID: o.ClientID,
		AdminRole: o.AdminRole, RolesClaim: o.RolesClaim, Scope: o.Scope, RedirectURL: o.RedirectURL, PublicMCPURL: o.PublicMCPURL,
		SecretConfigured: o.ClientSecret != "", Locked: locked, Active: active,
	}
	if v.AdminRole == "" {
		v.AdminRole = "mcp-admin"
	}
	if v.RolesClaim == "" {
		v.RolesClaim = "roles"
	}
	if v.Scope == "" {
		v.Scope = "mcp:tools"
	}
	return v
}

func (a *App) saveIDP(w http.ResponseWriter, r *http.Request) {
	if a.oidcLocked {
		http.Error(w, "Identity provider is configured via startup environment variables.", http.StatusForbidden)
		return
	}
	opts, err := parseIDPForm(r, a.repo)
	if err != nil {
		a.idpPage(w, r, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := a.repo.saveIDP(opts); err != nil {
		a.idpPage(w, r, "Could not save identity provider.", http.StatusInternalServerError)
		return
	}
	redirectSaved(w, r, "/idp")
}

func parseIDPForm(r *http.Request, repo *repository) (OIDCOptions, error) {
	issuer := strings.TrimSpace(r.PostFormValue("issuer"))
	audience := strings.TrimSpace(r.PostFormValue("audience"))
	clientID := strings.TrimSpace(r.PostFormValue("client_id"))
	secret := r.PostFormValue("client_secret")
	if err := validateIssuerURL(issuer); err != nil {
		return OIDCOptions{}, err
	}
	if audience == "" || clientID == "" {
		return OIDCOptions{}, errors.New("Audience and Client ID are required.")
	}
	if secret == "" {
		if prev, ok, err := repo.getIDP(); err == nil && ok {
			secret = prev.ClientSecret
		}
	}
	if secret == "" {
		return OIDCOptions{}, errors.New("Client secret is required.")
	}
	pubMCP, err := validatePublicMCPURL(r.PostFormValue("public_mcp_url"))
	if err != nil {
		return OIDCOptions{}, err
	}
	return OIDCOptions{
		Issuer:       issuer,
		Audience:     audience,
		ClientID:     clientID,
		ClientSecret: secret,
		AdminRole:    defaultStr(r.PostFormValue("admin_role"), "mcp-admin"),
		RolesClaim:   defaultStr(r.PostFormValue("roles_claim"), "roles"),
		Scope:        defaultStr(r.PostFormValue("scope"), "mcp:tools"),
		RedirectURL:  strings.TrimSpace(r.PostFormValue("redirect_url")),
		PublicMCPURL: pubMCP,
	}, nil
}

func defaultStr(v, fallback string) string {
	if s := strings.TrimSpace(v); s != "" {
		return s
	}
	return fallback
}

func (a *App) activateIDP(w http.ResponseWriter, r *http.Request) {
	if a.oidcLocked {
		http.Error(w, "Identity provider is configured via startup environment variables.", http.StatusForbidden)
		return
	}
	opts, ok, err := a.repo.getIDP()
	if err != nil || !ok {
		a.idpPage(w, r, "Save an identity provider configuration first.", http.StatusUnprocessableEntity)
		return
	}
	client, err := newOIDCClient(r.Context(), opts)
	if err != nil {
		a.idpPage(w, r, "OIDC discovery failed. Check the issuer URL and network reachability.", http.StatusUnprocessableEntity)
		return
	}
	if err := a.mcp.EnableOIDC(gateway.OIDCConfig{
		Issuer:        opts.Issuer,
		Audience:      opts.Audience,
		RequiredScope: opts.Scope,
		RolesClaim:    opts.RolesClaim,
		ResourceURL:   opts.PublicMCPURL,
	}); err != nil {
		a.idpPage(w, r, "Could not enable MCP OAuth verification.", http.StatusUnprocessableEntity)
		return
	}
	a.oidc.Store(client)
	if a.broker != nil && opts.PublicMCPURL != "" {
		a.broker.setPublicMCPURL(opts.PublicMCPURL)
		a.mcp.EnableLocalJWT(gateway.LocalJWTConfig{
			PublicKey:     &a.broker.privKey.PublicKey,
			PublicURL:     opts.PublicMCPURL,
			RequiredScope: opts.Scope,
		})
	}
	redirectSaved(w, r, "/idp")
}
