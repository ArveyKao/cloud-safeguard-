package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// EncodeCatalogJSON returns deterministic indented JSON bytes for a catalog.
func EncodeCatalogJSON(cat *Catalog) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cat); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeCatalogGZ returns deterministic gzip-compressed JSON for a catalog.
// The gzip header uses zero ModTime and an empty name.
func EncodeCatalogGZ(cat *Catalog) ([]byte, error) {
	raw, err := EncodeCatalogJSON(cat)
	if err != nil {
		return nil, err
	}
	return GzipBytes(raw)
}

// GzipBytes compresses data with a deterministic gzip header.
func GzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Name = ""
	zw.ModTime = time.Time{}
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteCatalogAtomic writes cat as <name>.json.gz via a temp file then rename.
func WriteCatalogAtomic(outDir, name string, cat *Catalog) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	data, err := EncodeCatalogGZ(cat)
	if err != nil {
		return err
	}
	final := filepath.Join(outDir, name+".json.gz")
	tmp, err := os.CreateTemp(outDir, name+".*.json.gz.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, final); err != nil {
		return fmt.Errorf("rename %s: %w", final, err)
	}
	ok = true
	return nil
}
