package ssf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
)

// loadStreams reads streams saved by saveLocked. An empty path or a missing
// file yields no streams.
func loadStreams(path string) (map[string]*stream, error) {
	streams := make(map[string]*stream)
	if path == "" {
		return streams, nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied state path
	if errors.Is(err, fs.ErrNotExist) {
		return streams, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read stream state: %w", err)
	}
	if err := json.Unmarshal(raw, &streams); err != nil {
		return nil, fmt.Errorf("decode stream state: %w", err)
	}
	for id, st := range streams {
		if st == nil || st.ID != id {
			return nil, fmt.Errorf("stream state entry %q is invalid", id)
		}
	}
	return streams, nil
}

// saveLocked writes every stream through a rename so a crash cannot leave a
// partial file. A failure is logged, because the in-memory state still works.
func (t *Transmitter) saveLocked() {
	if t.cfg.StatePath == "" {
		return
	}
	if err := writeStreams(t.cfg.StatePath, t.streams); err != nil {
		slog.Error("save stream state", "err", err)
	}
}

func writeStreams(path string, streams map[string]*stream) error {
	raw, err := json.Marshal(streams)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
