package gateway

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/crypt"
)

func TestMSAChildEnvironmentAndFilesAreIsolated(t *testing.T) {
	t.Setenv("MSA_PASSWORD", "unrelated-parent-password")
	t.Setenv("MSA_TLS_VERIFY", "false")
	t.Setenv("HTTP_PROXY", "http://unrelated-proxy.invalid")
	c := Configuration{Fields: map[string]string{"MSA_NAME": "test-lab", "MSA_HOST": "127.0.0.1:12345", "MSA_USERNAME": "monitor", "MSA_PASSWORD": "fixture-private-password"}}
	child, err := prepareChild(Registration{Profile: HPEMSA}, c)
	if err != nil {
		t.Fatal(err)
	}
	defer child.close()
	data, err := os.ReadFile(filepath.Join(child.dir, "arrays.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(c.Fields["MSA_PASSWORD"])) || bytes.Contains(data, []byte("password")) {
		t.Fatal("password persisted in child config")
	}
	for _, entry := range child.env {
		if strings.Contains(entry, "unrelated") || strings.HasPrefix(entry, "HTTP_PROXY=") {
			t.Fatal("parent settings leaked")
		}
	}
	for _, required := range []string{"MSA_TLS_VERIFY=true", "MSA_MODE=read", "PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring", "HOME=" + child.dir, "USERPROFILE=" + child.dir} {
		if !slices.Contains(child.env, required) {
			t.Fatal("missing child isolation setting")
		}
	}
	child.close()
	if _, err := os.Stat(child.dir); !os.IsNotExist(err) {
		t.Fatal("temporary child config not removed")
	}
}

func TestMSASpikeRejectsExternalTargetsAndSecretFallbackPolicies(t *testing.T) {
	c := Configuration{Fields: map[string]string{"MSA_NAME": "test-lab", "MSA_HOST": "192.0.2.1:443", "MSA_USERNAME": "monitor", "MSA_PASSWORD": "fixture-password"}}
	if child, err := prepareChild(Registration{Profile: HPEMSA}, c); err == nil {
		child.close()
		t.Fatal("external array target accepted")
	}
	reg := Registration{Profile: HPEMSA, Mode: PerUser, Args: []string{"-I", "-m", "hpe_msa_mcp"}, GlobalFields: []string{"MSA_PASSWORD"}}
	if validateProfile(reg) == nil {
		t.Fatal("per-user password fallback policy accepted")
	}
	reg.GlobalFields = []string{"MSA_HOST", "MSA_HOST"}
	if validateProfile(reg) == nil {
		t.Fatal("duplicate fixed-field policy accepted")
	}
}

func TestMSAFieldsAreEncryptedAtRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.sqlite")
	key := crypt.GenerateKey(crypt.AES256GCM)
	s, err := OpenStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{"MSA_NAME": "private-label", "MSA_USERNAME": "private-monitor", "MSA_PASSWORD": "fixture-private-password"}
	if err := s.Put("msa", "alice", Configuration{Fields: fields}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range fields {
		if bytes.Contains(data, []byte(value)) {
			t.Fatal("MSA plaintext persisted")
		}
	}
	s, err = OpenStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.Get("msa", "alice")
	if err != nil || got.Fields["MSA_PASSWORD"] != fields["MSA_PASSWORD"] {
		t.Fatal("encrypted MSA roundtrip failed")
	}
}
