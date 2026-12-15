package gateway

import (
	"database/sql"
	"encoding/json"
	"errors"

	"go.laravel.com/crypt"
	_ "modernc.org/sqlite"
)

// Configuration is the deliberately small fixture configuration contract.
type Configuration struct {
	SecretValues []string `json:"-"`
	APIKey       string
	Zone         string
	Fields       map[string]string
	ConfigFiles  map[string]string            `json:"ConfigFiles,omitempty"`
	Keyring      map[string]map[string]string `json:"Keyring,omitempty"`
}
type envelope struct {
	Server        string
	Owner         string
	Configuration Configuration
}

// Store persists encrypted configuration. The encryption key is never stored here.
type Store struct {
	db     *sql.DB
	cipher *crypt.Encrypter
}

func OpenStore(path, key string) (*Store, error) {
	cipher, err := crypt.New(key, crypt.AES256GCM)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(`CREATE TABLE IF NOT EXISTS credentials (
		server TEXT NOT NULL, owner TEXT NOT NULL, payload TEXT NOT NULL,
		PRIMARY KEY(server,owner))`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, cipher: cipher}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Put(server, owner string, c Configuration) error {
	if server == "" || owner == "" || (len(c.Fields) == 0 && (c.APIKey == "" || c.Zone == "")) {
		return errors.New("configuration fields required")
	}
	data, err := json.Marshal(envelope{server, owner, c})
	if err != nil {
		return err
	}
	payload := s.cipher.EncryptString(string(data))
	_, err = s.db.Exec(`INSERT INTO credentials(server,owner,payload) VALUES(?,?,?)
		ON CONFLICT(server,owner) DO UPDATE SET payload=excluded.payload`, server, owner, payload)
	return err
}

func (s *Store) Get(server, owner string) (Configuration, error) {
	var payload string
	if err := s.db.QueryRow("SELECT payload FROM credentials WHERE server=? AND owner=?", server, owner).Scan(&payload); err != nil {
		return Configuration{}, errors.New("configuration unavailable")
	}
	data, err := s.cipher.DecryptString(payload)
	if err != nil {
		return Configuration{}, errors.New("configuration unavailable")
	}
	var e envelope
	if json.Unmarshal([]byte(data), &e) != nil || e.Server != server || e.Owner != owner || (len(e.Configuration.Fields) == 0 && (e.Configuration.APIKey == "" || e.Configuration.Zone == "")) {
		return Configuration{}, errors.New("configuration unavailable")
	}
	return e.Configuration, nil
}
