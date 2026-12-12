package management

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"go.laravel.com/crypt"
)

func TestExpiredAdministratorSessionCannotReadManagementData(t *testing.T) {
	app, err := New(Options{DatabasePath: filepath.Join(t.TempDir(), "management.sqlite"), EncryptionKey: crypt.GenerateKey(crypt.AES256GCM), AdminPassword: "synthetic-local-admin-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	w := httptest.NewRecorder()
	if _, ok := app.newSession(w, true); !ok {
		t.Fatal("session was not created")
	}
	for key, s := range app.auth.sessions {
		s.expires = time.Now().Add(-time.Hour)
		app.auth.sessions[key] = s
	}
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/servers", nil)
	for _, cookie := range w.Result().Cookies() {
		r.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	app.ServeHTTP(response, r)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" {
		t.Fatal("expired session retained management access")
	}
}
