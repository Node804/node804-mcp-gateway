package management

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
	"go.laravel.com/crypt"
	_ "modernc.org/sqlite"
)

type record struct {
	ID, Name, Python      string
	Mode                  gateway.Mode
	Source                source
	Tools                 map[string][]string
	Configurations        map[string]gateway.Configuration
	GenericConfigurations map[string]environmentConfiguration
	Updated               time.Time
}
type event struct{ Actor, Action, Server, Time string }
type repository struct {
	db     *sql.DB
	cipher *crypt.Encrypter
}

func openRepository(path, key string) (*repository, error) {
	cipher, err := crypt.New(key, crypt.AES256GCM)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	r := &repository{db: db, cipher: cipher}
	if _, err := db.Exec(`PRAGMA busy_timeout=5000;
		CREATE TABLE IF NOT EXISTS management_meta (id INTEGER PRIMARY KEY CHECK(id=1), verifier TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS managed_servers (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS management_events (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, server TEXT NOT NULL, at TEXT NOT NULL);`); err != nil {
		_ = db.Close()
		return nil, err
	}
	var verifier string
	err = db.QueryRow("SELECT verifier FROM management_meta WHERE id=1").Scan(&verifier)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = db.Exec("INSERT INTO management_meta(id,verifier) VALUES(1,?)", cipher.EncryptString("mcp-gateway-management-v1"))
	} else if err == nil {
		var plain string
		plain, err = cipher.DecryptString(verifier)
		if err != nil || plain != "mcp-gateway-management-v1" {
			err = errors.New("management encryption key does not match this database")
		}
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = db.Close()
		return nil, err
	}
	return r, nil
}

func (r *repository) decode(id, payload string) (record, error) {
	var rec record
	plain, err := r.cipher.DecryptString(payload)
	if err != nil {
		return rec, errors.New("saved server could not be read")
	}
	if json.Unmarshal([]byte(plain), &rec) != nil || rec.ID != id {
		return record{}, errors.New("saved server could not be read")
	}
	return rec, nil
}
func (r *repository) get(id string) (record, error) {
	var payload string
	if err := r.db.QueryRow("SELECT payload FROM managed_servers WHERE id=?", id).Scan(&payload); err != nil {
		return record{}, err
	}
	return r.decode(id, payload)
}
func (r *repository) list() ([]record, error) {
	rows, err := r.db.Query("SELECT id,payload FROM managed_servers ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []record
	for rows.Next() {
		var id, payload string
		if err := rows.Scan(&id, &payload); err != nil {
			return nil, err
		}
		rec, err := r.decode(id, payload)
		if err != nil {
			return nil, err
		}
		all = append(all, rec)
	}
	return all, rows.Err()
}
func (r *repository) save(rec record, action string, mutate func(*record) error) error {
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if mutate != nil {
		var payload string
		if err := tx.QueryRow("SELECT payload FROM managed_servers WHERE id=?", rec.ID).Scan(&payload); err != nil {
			return err
		}
		rec, err = r.decode(rec.ID, payload)
		if err != nil {
			return err
		}
		if err := mutate(&rec); err != nil {
			return err
		}
	}
	rec.Updated = time.Now().UTC()
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if mutate == nil {
		_, err = tx.Exec("INSERT INTO managed_servers(id,payload) VALUES(?,?)", rec.ID, r.cipher.EncryptString(string(data)))
	} else {
		_, err = tx.Exec("UPDATE managed_servers SET payload=? WHERE id=?", r.cipher.EncryptString(string(data)), rec.ID)
	}
	if err != nil {
		return errors.New("changes could not be saved; the server ID may already exist")
	}
	if _, err := tx.Exec("INSERT INTO management_events(actor,action,server,at) VALUES(?,?,?,?)", "local-admin", action, rec.ID, rec.Updated.Format(time.RFC3339)); err != nil {
		return err
	}
	return tx.Commit()
}
func (r *repository) events() ([]event, error) {
	rows, err := r.db.Query("SELECT actor,action,server,at FROM management_events ORDER BY id DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []event
	for rows.Next() {
		var e event
		if err := rows.Scan(&e.Actor, &e.Action, &e.Server, &e.Time); err != nil {
			return nil, err
		}
		all = append(all, e)
	}
	return all, rows.Err()
}
