package management

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Node804/mcp-gateway/internal/gateway"
	"go.laravel.com/crypt"
	_ "modernc.org/sqlite"
)

type record struct {
	ID, Name, Python, Installed string
	UpdateStatus                string
	AvailableVersion            string
	UpdateCheckedAt             string
	Mode                        gateway.Mode
	Source                      source
	Tools                       map[string][]string
	DiscoveredTools             map[string]gateway.DiscoveredTool
	PredictedValues             []string
	PredictedSecrets            []string
	Configurations              map[string]gateway.Configuration
	GenericConfigurations       map[string]environmentConfiguration
	NodeManifestYAML            string `json:"NodeManifestYAML,omitempty"`
	ConfigVerified              bool   `json:"ConfigVerified,omitempty"`
	ConfigVerifiedAt            string `json:"ConfigVerifiedAt,omitempty"`
	ConfigTestLog               string `json:"ConfigTestLog,omitempty"`
	// Approved is the exact command an administrator enabled, for ApprovedMode.
	// A different command or mode is not covered by the approval.
	Approved     []string
	ApprovedMode gateway.Mode
	Enabled      bool
	Updated      time.Time
}
type event struct{ Actor, Action, Server, Time string }
type callEvent struct{ Subject, Server, Tool, Decision, Outcome, Time string }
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
		CREATE TABLE IF NOT EXISTS management_idp (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS management_oauth_keys (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS management_oauth_clients (client_id TEXT PRIMARY KEY, payload TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS management_users (subject TEXT PRIMARY KEY, payload TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS management_role_groups (name TEXT PRIMARY KEY, payload TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS management_user_selections (subject TEXT NOT NULL, server TEXT NOT NULL, enabled INTEGER NOT NULL, PRIMARY KEY(subject, server));
		CREATE TABLE IF NOT EXISTS managed_servers (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS management_events (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, server TEXT NOT NULL, at TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS mcp_calls (id INTEGER PRIMARY KEY, subject TEXT NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL, decision TEXT NOT NULL, outcome TEXT NOT NULL, at TEXT NOT NULL);`); err != nil {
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
	if rec.Source.Kind == "" {
		rec.Source.Kind = "local"
		if len(rec.Source.Arguments) == 0 {
			rec.Source.Arguments = []string{"-I", "-m", "hpe_msa_mcp"}
		}
	}
	if len(rec.Configurations) > 0 && len(rec.GenericConfigurations) == 0 {
		rec.GenericConfigurations = map[string]environmentConfiguration{}
		for owner, cfg := range rec.Configurations {
			env := environmentConfiguration{Values: map[string]string{}, Secrets: map[string]string{}}
			for k, v := range cfg.Fields {
				if k == "MSA_PASSWORD" {
					env.Secrets[k] = v
				} else {
					env.Values[k] = v
				}
			}
			rec.GenericConfigurations[owner] = env
		}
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
		previousCommand, previousMode := rec.command(), rec.Mode
		previousRunnable := rec.runnable()
		if err := mutate(&rec); err != nil {
			return err
		}
		if !slices.Equal(previousCommand, rec.command()) || previousMode != rec.Mode || previousRunnable != rec.runnable() {
			// Withdrawal is durable, not a comparison against dormant approval.
			// Restoring an old command must still require a new explicit Enable.
			rec.Approved, rec.ApprovedMode, rec.Enabled = nil, "", false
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
func (r *repository) delete(id string) error {
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec("DELETE FROM managed_servers WHERE id=?", id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.Exec("INSERT INTO management_events(actor,action,server,at) VALUES(?,?,?,?)", "local-admin", "Server deleted", id, time.Now().UTC().Format(time.RFC3339)); err != nil {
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

// note records an administrator action that changes no server record.
func (r *repository) note(action, server string) error {
	_, err := r.db.Exec("INSERT INTO management_events(actor,action,server,at) VALUES(?,?,?,?)", "local-admin", action, server, time.Now().UTC().Format(time.RFC3339))
	return err
}

// recordCall stores one MCP call's audit fields; the gateway passes no
// arguments, results, tokens or configuration values.
func (r *repository) recordCall(c gateway.CallRecord) {
	_, _ = r.db.Exec("INSERT INTO mcp_calls(subject,server,tool,decision,outcome,at) VALUES(?,?,?,?,?,?)", c.Subject, c.Server, c.Tool, c.Decision, c.Outcome, time.Now().UTC().Format(time.RFC3339))
}
func (r *repository) calls() ([]callEvent, error) {
	rows, err := r.db.Query("SELECT subject,server,tool,decision,outcome,at FROM mcp_calls ORDER BY id DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []callEvent
	for rows.Next() {
		var c callEvent
		if err := rows.Scan(&c.Subject, &c.Server, &c.Tool, &c.Decision, &c.Outcome, &c.Time); err != nil {
			return nil, err
		}
		all = append(all, c)
	}
	return all, rows.Err()
}

func (r *repository) saveIDP(opts OIDCOptions) error {
	// #nosec G117 -- serialized only to be encrypted immediately by r.cipher.EncryptString.
	data, err := json.Marshal(opts)
	if err != nil {
		return err
	}
	payload := r.cipher.EncryptString(string(data))
	if _, err := r.db.Exec("INSERT INTO management_idp(id,payload) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", payload); err != nil {
		return err
	}
	return r.note("Identity provider saved", "idp")
}

func (r *repository) getIDP() (OIDCOptions, bool, error) {
	var payload string
	if err := r.db.QueryRow("SELECT payload FROM management_idp WHERE id=1").Scan(&payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return OIDCOptions{}, false, nil
		}
		return OIDCOptions{}, false, err
	}
	plain, err := r.cipher.DecryptString(payload)
	if err != nil {
		return OIDCOptions{}, false, errors.New("saved identity provider could not be read")
	}
	var opts OIDCOptions
	if json.Unmarshal([]byte(plain), &opts) != nil {
		return OIDCOptions{}, false, errors.New("saved identity provider could not be read")
	}
	return opts, true, nil
}

func (r *repository) setUserSelection(subject, server string, enabled bool) error {
	val := 0
	if enabled {
		val = 1
	}
	if _, err := r.db.Exec("INSERT INTO management_user_selections(subject,server,enabled) VALUES(?,?,?) ON CONFLICT(subject,server) DO UPDATE SET enabled=excluded.enabled", subject, server, val); err != nil {
		return err
	}
	action := "User disabled server"
	if enabled {
		action = "User enabled server"
	}
	return r.note(action, server)
}

func (r *repository) isUserSelected(subject, server string) bool {
	var enabled int
	if err := r.db.QueryRow("SELECT enabled FROM management_user_selections WHERE subject=? AND server=?", subject, server).Scan(&enabled); err != nil {
		return true
	}
	return enabled != 0
}

func (r *repository) userSelections(subject string) map[string]bool {
	out := map[string]bool{}
	rows, err := r.db.Query("SELECT server, enabled FROM management_user_selections WHERE subject=?", subject)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var srv string
		var enabled int
		if rows.Scan(&srv, &enabled) == nil {
			out[srv] = enabled != 0
		}
	}
	return out
}
