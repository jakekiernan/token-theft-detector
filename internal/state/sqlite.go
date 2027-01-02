package state

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // registers the CGO-free sqlite driver
)

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  actor_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  established TEXT NOT NULL,
  last TEXT NOT NULL,
  observations TEXT NOT NULL,
  revoked_at TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  fired TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS families (
  id TEXT PRIMARY KEY,
  actor_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  current TEXT NOT NULL,
  retired TEXT NOT NULL,
  last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
  id TEXT PRIMARY KEY,
  mints TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  burst_open INTEGER NOT NULL
);
`

// OpenSQLite opens path in WAL mode and loads unexpired rows into memory.
// WAL lets a reader inspect the file while the detector writes. The driver is
// pure Go so the binary stays CGO-free.
func OpenSQLite(path string, cfg Config) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("sqlite path is required")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("wal: %w", err)
	}
	if _, err := db.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("busy_timeout: %w", err)
	}
	if _, err := db.Exec(`PRAGMA synchronous=NORMAL`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("synchronous: %w", err)
	}
	if _, err := db.Exec(sqliteSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	s := New(cfg)
	s.db = db
	if err := s.load(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// JournalMode reports the SQLite journal mode. Tests use it to confirm WAL.
func (s *Store) JournalMode() (string, error) {
	if s.db == nil {
		return "", fmt.Errorf("store is not sqlite")
	}
	var mode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		return "", err
	}
	return mode, nil
}

func (s *Store) load() error {
	if err := s.loadSessions(); err != nil {
		return err
	}
	if err := s.loadFamilies(); err != nil {
		return err
	}
	return s.loadClients()
}

func (s *Store) loadSessions() error {
	rows, err := s.db.Query(`SELECT id, actor_id, client_id, established, last, observations, revoked_at, last_seen, fired FROM sessions`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sess Session
		var established, last, observations, revoked, lastSeen, fired string
		if err := rows.Scan(&sess.ID, &sess.ActorID, &sess.ClientID, &established, &last, &observations, &revoked, &lastSeen, &fired); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(established), &sess.Established); err != nil {
			return fmt.Errorf("session %s established: %w", sess.ID, err)
		}
		if err := json.Unmarshal([]byte(last), &sess.Last); err != nil {
			return fmt.Errorf("session %s last: %w", sess.ID, err)
		}
		if err := json.Unmarshal([]byte(observations), &sess.Observations); err != nil {
			return fmt.Errorf("session %s observations: %w", sess.ID, err)
		}
		if revoked != "" {
			ts, err := time.Parse(time.RFC3339Nano, revoked)
			if err != nil {
				return fmt.Errorf("session %s revoked_at: %w", sess.ID, err)
			}
			sess.RevokedAt = ts
		}
		ts, err := time.Parse(time.RFC3339Nano, lastSeen)
		if err != nil {
			return fmt.Errorf("session %s last_seen: %w", sess.ID, err)
		}
		sess.LastSeen = ts
		var firedIDs []string
		if err := json.Unmarshal([]byte(fired), &firedIDs); err != nil {
			return fmt.Errorf("session %s fired: %w", sess.ID, err)
		}
		sess.Fired = make(map[string]struct{}, len(firedIDs))
		for _, id := range firedIDs {
			sess.Fired[id] = struct{}{}
		}
		s.sessions[sess.ID] = &sess
	}
	return rows.Err()
}

func (s *Store) loadFamilies() error {
	rows, err := s.db.Query(`SELECT id, actor_id, client_id, session_id, current, retired, last_seen FROM families`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var fam Family
		var retired, lastSeen string
		if err := rows.Scan(&fam.ID, &fam.ActorID, &fam.ClientID, &fam.SessionID, &fam.Current, &retired, &lastSeen); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(retired), &fam.Retired); err != nil {
			return fmt.Errorf("family %s retired: %w", fam.ID, err)
		}
		ts, err := time.Parse(time.RFC3339Nano, lastSeen)
		if err != nil {
			return fmt.Errorf("family %s last_seen: %w", fam.ID, err)
		}
		fam.LastSeen = ts
		s.families[fam.ID] = &fam
	}
	return rows.Err()
}

func (s *Store) loadClients() error {
	rows, err := s.db.Query(`SELECT id, mints, last_seen, burst_open FROM clients`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var c Client
		var mints, lastSeen string
		var burst int
		if err := rows.Scan(&c.ID, &mints, &lastSeen, &burst); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(mints), &c.Mints); err != nil {
			return fmt.Errorf("client %s mints: %w", c.ID, err)
		}
		ts, err := time.Parse(time.RFC3339Nano, lastSeen)
		if err != nil {
			return fmt.Errorf("client %s last_seen: %w", c.ID, err)
		}
		c.LastSeen = ts
		c.BurstOpen = burst != 0
		s.clients[c.ID] = &c
	}
	return rows.Err()
}

// persist writes pending rows in one transaction. A failed commit keeps them
// pending, so the next flush retries the same rows.
func (s *Store) persist() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for id, live := range s.pending.sessions {
		if err := s.persistSession(tx, id, live); err != nil {
			return err
		}
	}
	for id, live := range s.pending.families {
		if err := s.persistFamily(tx, id, live); err != nil {
			return err
		}
	}
	for id, live := range s.pending.clients {
		if err := s.persistClient(tx, id, live); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.pending = newPending()
	return nil
}

func (s *Store) persistSession(tx *sql.Tx, id string, live bool) error {
	sess := s.sessions[id]
	if !live || sess == nil {
		_, err := tx.Exec(`DELETE FROM sessions WHERE id = ?`, id)
		return err
	}
	established, err := json.Marshal(sess.Established)
	if err != nil {
		return err
	}
	last, err := json.Marshal(sess.Last)
	if err != nil {
		return err
	}
	obs, err := json.Marshal(sess.Observations)
	if err != nil {
		return err
	}
	fired := make([]string, 0, len(sess.Fired))
	for rule := range sess.Fired {
		fired = append(fired, rule)
	}
	firedJSON, err := json.Marshal(fired)
	if err != nil {
		return err
	}
	revoked := ""
	if !sess.RevokedAt.IsZero() {
		revoked = sess.RevokedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err = tx.Exec(`INSERT OR REPLACE INTO sessions (id, actor_id, client_id, established, last, observations, revoked_at, last_seen, fired) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.ActorID, sess.ClientID, string(established), string(last), string(obs), revoked, sess.LastSeen.UTC().Format(time.RFC3339Nano), string(firedJSON))
	return err
}

func (s *Store) persistFamily(tx *sql.Tx, id string, live bool) error {
	fam := s.families[id]
	if !live || fam == nil {
		_, err := tx.Exec(`DELETE FROM families WHERE id = ?`, id)
		return err
	}
	retired, err := json.Marshal(fam.Retired)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT OR REPLACE INTO families (id, actor_id, client_id, session_id, current, retired, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		fam.ID, fam.ActorID, fam.ClientID, fam.SessionID, fam.Current, string(retired), fam.LastSeen.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) persistClient(tx *sql.Tx, id string, live bool) error {
	c := s.clients[id]
	if !live || c == nil {
		_, err := tx.Exec(`DELETE FROM clients WHERE id = ?`, id)
		return err
	}
	mints, err := json.Marshal(c.Mints)
	if err != nil {
		return err
	}
	burst := 0
	if c.BurstOpen {
		burst = 1
	}
	_, err = tx.Exec(`INSERT OR REPLACE INTO clients (id, mints, last_seen, burst_open) VALUES (?, ?, ?, ?)`,
		c.ID, string(mints), c.LastSeen.UTC().Format(time.RFC3339Nano), burst)
	return err
}
