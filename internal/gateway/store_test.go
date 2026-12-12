package gateway

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.laravel.com/crypt"
)

func TestEncryptedPersistenceAndIntegrity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.sqlite")
	key := crypt.GenerateKey(crypt.AES256GCM)
	s, err := OpenStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	secret := "fixture-persistent-secret"
	if err := s.Put("server", "alice", Configuration{APIKey: secret, Zone: "private-zone"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte("private-zone")) {
		t.Fatal("plaintext in database")
	}
	s, err = OpenStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.Get("server", "alice")
	if err != nil || got.APIKey != secret {
		t.Fatal("persistent roundtrip failed")
	}
	wrong, err := OpenStore(path, crypt.GenerateKey(crypt.AES256GCM))
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if _, err := wrong.Get("server", "alice"); err == nil {
		t.Fatal("wrong key accepted")
	}
	var payload string
	if err := s.db.QueryRow("SELECT payload FROM credentials").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO credentials(server,owner,payload) VALUES(?,?,?)", "server", "bob", payload); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("server", "bob"); err == nil {
		t.Fatal("ciphertext owner substitution accepted")
	}
	if _, err := s.db.Exec("UPDATE credentials SET payload=? WHERE owner=?", strings.Repeat("A", len(payload)), "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("server", "alice"); err == nil {
		t.Fatal("tampered payload accepted")
	}
}

func TestMissingEncryptionKeyFailsClosed(t *testing.T) {
	if s, err := OpenStore(filepath.Join(t.TempDir(), "vault.sqlite"), ""); err == nil {
		_ = s.Close()
		t.Fatal("empty key accepted")
	}
}
