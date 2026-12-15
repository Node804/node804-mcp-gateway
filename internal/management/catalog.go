package management

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func loadCatalogEntriesFromDir(dir string) []catalogEntry {
	var entries []catalogEntry
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return entries
	}
	manifestsRoot := filepath.Join(filepath.Clean(dir), "manifests")
	root, err := os.OpenRoot(manifestsRoot)
	if err != nil {
		return entries
	}
	defer root.Close()
	_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || (d.Name() != "node.yaml" && d.Name() != "node.json") {
			return nil
		}
		raw, readErr := root.ReadFile(rel)
		if readErr != nil {
			return nil
		}
		m, parseErr := parseNodeManifest(string(raw))
		if parseErr != nil {
			return nil
		}
		entries = upsertCatalogEntry(entries, catalogEntryFromManifest(m, string(raw)))
		return nil
	})
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name == entries[j].Name {
			return entries[i].ID < entries[j].ID
		}
		return entries[i].Name < entries[j].Name
	})
	return entries
}

func catalogEntryFromManifest(m nodeManifest, raw string) catalogEntry {
	entry := catalogEntry{
		ID:          m.ID,
		Name:        m.Title,
		Package:     m.Runtime.Identifier,
		Version:     m.Runtime.Version,
		Python:      m.Runtime.Python,
		Repository:  m.Homepage,
		Description: m.Description,
		Entrypoint:  m.Runtime.Entrypoint,
		ManifestRaw: raw,
	}
	if entry.Entrypoint == "" {
		entry.Entrypoint = entry.Package
	}
	if entry.Python == "" {
		entry.Python = "3.13+"
	}
	return entry
}

func upsertCatalogEntry(entries []catalogEntry, entry catalogEntry) []catalogEntry {
	for i, existing := range entries {
		if existing.ID == entry.ID {
			entries[i] = entry
			return entries
		}
	}
	return append(entries, entry)
}
