package msaspike

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// simulator only binds loopback; no handler logs request paths or credential digests.
type simulator struct {
	server *httptest.Server
	ca     string
	mu     sync.Mutex
	logins map[string]int
	reads  map[string]int
}

func newSimulator(dir string) (*simulator, error) {
	s := &simulator{logins: map[string]int{}, reads: map[string]int{}}
	digests := map[string]string{}
	for _, user := range []string{"alice", "bob", "global"} {
		digest := sha256.Sum256([]byte(user + "-monitor_fixture-" + user + "-password"))
		digests[hex.EncodeToString(digest[:])] = user
	}
	s.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			http.Error(w, "read only", 405)
			return
		}
		if digest, ok := strings.CutPrefix(r.URL.Path, "/api/login/"); ok {
			user, known := digests[digest]
			if !known {
				w.WriteHeader(401)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": []any{map[string]any{"response-type": "Error", "return-code": -1, "response": "authentication failed"}}})
				return
			}
			s.mu.Lock()
			s.logins[user]++
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"status": []any{map[string]any{"response-type": "Success", "return-code": 0, "response": "fixture-session-" + user}}})
			return
		}
		if r.URL.Path == "/api/show/system" {
			user, ok := strings.CutPrefix(r.Header.Get("sessionKey"), "fixture-session-")
			if !ok || (user != "alice" && user != "bob" && user != "global") {
				http.Error(w, "session required", 401)
				return
			}
			s.mu.Lock()
			s.reads[user]++
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"system": []any{map[string]any{"system-name": "msa-" + user + "-lab", "product-id": "MSA-simulator", "health": "OK"}}, "status": []any{map[string]any{"response-type": "Success", "return-code": 0}}})
			return
		}
		http.NotFound(w, r)
	}))
	s.ca = filepath.Join(dir, "simulator-ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.server.Certificate().Raw})
	if err := os.WriteFile(s.ca, data, 0600); err != nil {
		s.server.Close()
		return nil, err
	}
	return s, nil
}

func (s *simulator) verify() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, user := range []string{"alice", "bob", "global"} {
		if s.logins[user] != 1 || s.reads[user] != 1 {
			return fmt.Errorf("%s simulator login/read count mismatch", user)
		}
	}
	return nil
}
