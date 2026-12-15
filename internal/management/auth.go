package management

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"go.laravel.com/hash"
)

type session struct {
	csrf    string
	admin   bool
	subject string
	roles   []string
	expires time.Time
}
type failures struct {
	count int
	until time.Time
}
type authentication struct {
	mu       sync.Mutex
	sessions map[[32]byte]session
	failures map[string]failures
	password string
}

func randomValue() string {
	v := make([]byte, 32)
	_, _ = rand.Read(v)
	return base64.RawURLEncoding.EncodeToString(v)
}
func (a *App) current(r *http.Request) (session, bool) {
	cookie, err := r.Cookie("gateway_session")
	if err != nil {
		return session{}, false
	}
	a.auth.mu.Lock()
	defer a.auth.mu.Unlock()
	key := sha256.Sum256([]byte(cookie.Value))
	s, ok := a.auth.sessions[key]
	if !ok || !time.Now().Before(s.expires) {
		delete(a.auth.sessions, key)
		return session{}, false
	}
	return s, true
}
func (a *App) newSession(w http.ResponseWriter, admin bool) (session, bool) {
	return a.newUserSession(w, admin, "", nil)
}

func (a *App) newUserSession(w http.ResponseWriter, admin bool, subject string, roles []string) (session, bool) {
	a.auth.mu.Lock()
	defer a.auth.mu.Unlock()
	for key, s := range a.auth.sessions {
		if time.Now().After(s.expires) {
			delete(a.auth.sessions, key)
		}
	}
	if len(a.auth.sessions) >= 1024 {
		return session{}, false
	}
	value := randomValue()
	s := session{csrf: randomValue(), admin: admin, subject: subject, roles: slices.Clone(roles), expires: time.Now().Add(time.Hour)}
	a.auth.sessions[sha256.Sum256([]byte(value))] = s
	// #nosec G124 -- SecureCookies is false only on loopback HTTP development listeners.
	http.SetCookie(w, &http.Cookie{Name: "gateway_session", Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: a.secureCookies, MaxAge: 3600})
	return s, true
}
func (a *App) revoke(r *http.Request) {
	if c, err := r.Cookie("gateway_session"); err == nil {
		a.auth.mu.Lock()
		delete(a.auth.sessions, sha256.Sum256([]byte(c.Value)))
		a.auth.mu.Unlock()
	}
}
func csrfValid(r *http.Request, s session) bool {
	return s.csrf != "" && subtle.ConstantTimeCompare([]byte(s.csrf), []byte(r.PostFormValue("csrf"))) == 1
}
func (a *App) loginLimited(r *http.Request) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	a.auth.mu.Lock()
	defer a.auth.mu.Unlock()
	for key, f := range a.auth.failures {
		if time.Now().After(f.until) {
			delete(a.auth.failures, key)
		}
	}
	f := a.auth.failures[ip]
	return f.count >= 5 || (len(a.auth.failures) >= 1024 && f.count == 0)
}
func (a *App) failedLogin(r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	a.auth.mu.Lock()
	defer a.auth.mu.Unlock()
	f := a.auth.failures[ip]
	if f.count == 0 {
		f.until = time.Now().Add(15 * time.Minute)
	}
	f.count++
	a.auth.failures[ip] = f
}
func (a *App) login(w http.ResponseWriter, r *http.Request, s session) {
	if a.loginLimited(r) {
		a.render(w, r, pageData{Page: "login", Title: "Sign in", Error: "Too many sign-in attempts. Try again in 15 minutes."}, 429)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	if username != "" {
		u, ok, err := a.repo.getUser(username)
		if err != nil || !ok || u.PasswordHash == "" || len(password) > 72 || !hash.Check(password, u.PasswordHash) {
			a.failedLogin(r)
			a.render(w, r, pageData{Page: "login", Title: "Sign in", Error: "Invalid username or password."}, 401)
			return
		}
		a.revoke(r)
		a.repo.recordUserLogin(u.Subject)
		if _, ok := a.newUserSession(w, u.GatewayAdmin, u.Subject, u.Roles); !ok {
			http.Error(w, "Session capacity reached", 503)
			return
		}
		target := "/my"
		if u.GatewayAdmin {
			target = "/"
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	if len(password) > 72 || !hash.Check(password, a.auth.password) {
		a.failedLogin(r)
		a.render(w, r, pageData{Page: "login", Title: "Sign in", Error: "The administrator password is incorrect."}, 401)
		return
	}
	a.revoke(r)
	if _, ok := a.newSession(w, true); !ok {
		http.Error(w, "Session capacity reached", 503)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
