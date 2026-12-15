package management

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

var oauthAuthTmpl = template.Must(template.New("oauth").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize {{.ClientName}} - MCP Gateway</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0e1116;color:#e6edf3;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:1rem}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;max-width:420px;width:100%;padding:1.5rem;box-shadow:0 8px 24px rgba(0,0,0,.4)}
h1{font-size:1.15rem;margin:0 0 .35rem}p{color:#8b949e;font-size:.9rem;margin:0 0 1rem}
label{display:block;font-size:.85rem;margin:.75rem 0 .25rem;color:#c9d1d9}
input{width:100%;box-sizing:border-box;padding:.55rem .7rem;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3}
.btn{width:100%;margin-top:1rem;padding:.6rem .9rem;border-radius:6px;border:0;font-weight:600;cursor:pointer;font-size:.92rem}
.primary{background:#f06529;color:#fff}.secondary{background:#21262d;color:#e6edf3;border:1px solid #30363d}
.err{background:#3d1a1a;border:1px solid #8c2f2f;color:#ffb4b4;padding:.6rem .75rem;border-radius:6px;font-size:.85rem;margin-bottom:.9rem}
.meta{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:.7rem;font-size:.85rem;margin-bottom:1rem}
code{color:#ffa657}
</style></head><body><main class="card">
{{if .Ticket}}
  <h1>Grant access to {{.ClientName}}</h1>
  <p>Signed in as <code>{{.Subject}}</code></p>
  <div class="meta"><div><strong>Scope:</strong> <code>{{.Scope}}</code></div><div><strong>Redirect:</strong> <code>{{.RedirectURI}}</code></div></div>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="ticket" value="{{.Ticket}}">
    <input type="hidden" name="client_id" value="{{.ClientID}}">
    <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
    <input type="hidden" name="code_challenge" value="{{.Challenge}}">
    <input type="hidden" name="scope" value="{{.Scope}}">
    <input type="hidden" name="state" value="{{.State}}">
    <button class="btn primary" type="submit" name="action" value="approve">Authorize {{.ClientName}}</button>
    <button class="btn secondary" type="submit" name="action" value="deny">Deny</button>
  </form>
{{else}}
  <h1>Sign in to MCP Gateway</h1>
  <p><strong>{{.ClientName}}</strong> is requesting access (<code>{{.Scope}}</code>).</p>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="action" value="local_login">
    <input type="hidden" name="client_id" value="{{.ClientID}}">
    <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
    <input type="hidden" name="code_challenge" value="{{.Challenge}}">
    <input type="hidden" name="scope" value="{{.Scope}}">
    <input type="hidden" name="state" value="{{.State}}">
    <label for="username">Username</label>
    <input id="username" name="username" required autocomplete="username">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required autocomplete="current-password">
    <button class="btn primary" type="submit">Sign in</button>
  </form>
  {{if .HasExternalOIDC}}
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="action" value="ext_oidc">
    <input type="hidden" name="client_id" value="{{.ClientID}}">
    <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
    <input type="hidden" name="code_challenge" value="{{.Challenge}}">
    <input type="hidden" name="scope" value="{{.Scope}}">
    <input type="hidden" name="state" value="{{.State}}">
    <button class="btn secondary" type="submit">Sign in with External OIDC</button>
  </form>
  {{end}}
{{end}}
</main></body></html>`))

func initAppOAuthBroker(a *App, publicURL string, oidcClient *oidcClient) error {
	scope := "mcp:tools"
	if oidcClient != nil {
		if publicURL == "" {
			publicURL = oidcClient.opts.PublicMCPURL
		}
		if oidcClient.opts.Scope != "" {
			scope = oidcClient.opts.Scope
		}
	}
	broker, err := newOAuthBroker(a, publicURL)
	if err != nil {
		return err
	}
	a.broker = broker
	a.mcp.EnableLocalJWT(gateway.LocalJWTConfig{
		PublicKey:     &broker.privKey.PublicKey,
		PublicURL:     publicURL,
		RequiredScope: scope,
	})
	return nil
}

func (b *oauthBroker) serveHTTP(w http.ResponseWriter, r *http.Request) bool {
	if b == nil {
		return false
	}
	routes := map[string]func(http.ResponseWriter, *http.Request){
		"GET /.well-known/oauth-authorization-server": b.handleASMetadata,
		"GET /.well-known/jwks.json":                  b.handleJWKS,
		"POST /oauth/register":                        b.handleRegister,
		"GET /oauth/authorize":                        b.handleAuthorize,
		"POST /oauth/authorize":                       b.handleAuthorize,
		"GET /oauth/oidc/callback":                    b.handleOIDCCallback,
		"POST /oauth/token":                           b.handleToken,
	}
	if h, ok := routes[r.Method+" "+r.URL.Path]; ok {
		h(w, r)
		return true
	}
	return false
}

func loadOrCreateOAuthKey(repo *repository) (*ecdsa.PrivateKey, string, error) {
	var payload string
	err := repo.db.QueryRow("SELECT payload FROM management_oauth_keys WHERE id=1").Scan(&payload)
	if err == nil {
		plain, decErr := repo.cipher.DecryptString(payload)
		if decErr != nil {
			return nil, "", decErr
		}
		der, decErr := base64.StdEncoding.DecodeString(plain)
		if decErr != nil {
			return nil, "", decErr
		}
		priv, parseErr := x509.ParseECPrivateKey(der)
		if parseErr != nil {
			return nil, "", parseErr
		}
		return priv, keyThumbprint(&priv.PublicKey), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, "", err
	}
	enc := repo.cipher.EncryptString(base64.StdEncoding.EncodeToString(der))
	if _, err := repo.db.Exec("INSERT INTO management_oauth_keys(id,payload) VALUES(1,?)", enc); err != nil {
		return nil, "", err
	}
	return priv, keyThumbprint(&priv.PublicKey), nil
}

func keyThumbprint(pub *ecdsa.PublicKey) string {
	raw, _ := pub.Bytes()
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func (r *repository) countOAuthClients() (int, error) {
	var n int
	err := r.db.QueryRow("SELECT COUNT(*) FROM management_oauth_clients").Scan(&n)
	return n, err
}

func (r *repository) saveOAuthClient(c oauthClientRecord) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	payload := r.cipher.EncryptString(string(data))
	_, err = r.db.Exec("INSERT INTO management_oauth_clients(client_id,payload) VALUES(?,?) ON CONFLICT(client_id) DO UPDATE SET payload=excluded.payload", c.ClientID, payload)
	return err
}

func (r *repository) getOAuthClient(clientID string) (oauthClientRecord, bool, error) {
	var payload string
	if err := r.db.QueryRow("SELECT payload FROM management_oauth_clients WHERE client_id=?", clientID).Scan(&payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return oauthClientRecord{}, false, nil
		}
		return oauthClientRecord{}, false, err
	}
	plain, err := r.cipher.DecryptString(payload)
	if err != nil {
		return oauthClientRecord{}, false, err
	}
	var c oauthClientRecord
	if err := json.Unmarshal([]byte(plain), &c); err != nil {
		return oauthClientRecord{}, false, err
	}
	return c, true, nil
}

func validateDCRRedirectURI(raw string) error {
	if strings.Contains(raw, "*") || strings.TrimSpace(raw) != raw {
		return errors.New("invalid redirect_uri")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment != "" {
		return errors.New("invalid redirect_uri")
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
	return errors.New("redirect_uri must use HTTPS or loopback HTTP")
}

func (b *oauthBroker) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_client_metadata", "Invalid JSON payload.")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_redirect_uri", "Between 1 and 10 redirect_uris are required.")
		return
	}
	for _, uri := range req.RedirectURIs {
		if err := validateDCRRedirectURI(uri); err != nil {
			oauthErrorJSON(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}
	authMethod := req.AuthMethod
	if authMethod == "" {
		authMethod = "none"
	}
	if authMethod != "none" && authMethod != "client_secret_post" {
		oauthErrorJSON(w, http.StatusBadRequest, "invalid_client_metadata", "Unsupported token_endpoint_auth_method.")
		return
	}
	count, err := b.app.repo.countOAuthClients()
	if err != nil || count >= maxRegisteredOAuthClients {
		oauthErrorJSON(w, http.StatusTooManyRequests, "invalid_client_metadata", "Client registration capacity reached.")
		return
	}
	name := strings.TrimSpace(req.ClientName)
	if name == "" {
		name = "MCP Client"
	}
	rec := oauthClientRecord{
		ClientID:     "mcp_" + randomValue()[:24],
		ClientName:   name,
		RedirectURIs: req.RedirectURIs,
		AuthMethod:   authMethod,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	var plainSecret string
	if authMethod == "client_secret_post" {
		plainSecret = randomValue()
		sum := sha256.Sum256([]byte(plainSecret))
		rec.SecretHash = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if err := b.app.repo.saveOAuthClient(rec); err != nil {
		oauthErrorJSON(w, http.StatusInternalServerError, "server_error", "Could not register client.")
		return
	}
	resp := map[string]any{
		"client_id":                  rec.ClientID,
		"client_name":                rec.ClientName,
		"redirect_uris":              rec.RedirectURIs,
		"token_endpoint_auth_method": rec.AuthMethod,
	}
	if plainSecret != "" {
		resp["client_secret"] = plainSecret
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}
