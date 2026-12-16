package msix

import (
	"archive/zip"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode/utf16"
)

const directoryMarkerName = "MSIXPackagingToolGeneratedFile.txt"

// NewBuilderWithDirectoryMarkers creates a [Builder] that preserves the given
// package-relative directory paths. Build adds a visible, zero-byte
// MSIXPackagingToolGeneratedFile.txt only in otherwise empty leaves. The
// installed directory contains this file and retains normal package permissions.
//
// A file or a deeper directory already provides its parents. Requests are
// case-insensitive, accept either slash and one optional trailing separator,
// and never replace caller files. Build reports invalid paths and conflicts.
func NewBuilderWithDirectoryMarkers(packagePaths ...string) Builder {
	b := &builder{}
	leaves := make(map[string]string, len(packagePaths))
	for _, name := range packagePaths {
		dir, err := payloadPath(strings.TrimSuffix(strings.ReplaceAll(name, `\`, "/"), "/"))
		if err != nil {
			b.errs = append(b.errs, fmt.Errorf("msix: directory %q: %w", name, err))
			continue
		}
		key := windowsPathKey(dir)
		root, _, _ := strings.Cut(key, "/")
		if root == "APPXMETADATA" || root == "MICROSOFT.SYSTEM.PACKAGE.METADATA" {
			b.errs = append(b.errs, fmt.Errorf("msix: directory %q conflicts with reserved metadata", name))
			continue
		}
		// Keep one authored spelling independent of request order.
		if prev, ok := leaves[key]; !ok || dir < prev {
			leaves[key] = dir
		}
	}
	// A deeper request always supplies its parents, even if a caller file
	// ultimately supplies that deeper path too.
	for key := range leaves {
		for p := parentKey(key); p != ""; p = parentKey(p) {
			delete(leaves, p)
		}
	}
	b.directories = slices.Sorted(maps.Values(leaves))
	return b
}

func parentKey(key string) string {
	if i := strings.LastIndexByte(key, '/'); i >= 0 {
		return key[:i]
	}
	return ""
}

// directoryMarkers uses the same Windows ownership tables as caller payloads.
// No generated files are retained across builds.
func (b *builder) directoryMarkers(owners, dirs map[string]string) ([]fileEntry, error) {
	var markers []fileEntry
	for _, dir := range b.directories {
		if _, ok := dirs[windowsPathKey(dir)]; ok {
			continue
		}
		name := dir + "/" + directoryMarkerName
		// OPC uses escaped ZIP part names and unescaped block map names.
		// Escape UTF-8 bytes except unreserved characters and path separators.
		part := strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(name), "+", "%20"), "%2F", "/")
		// BlockMapSchema.xsd limits ST_FileName to 32767 characters and
		// ST_HeaderSize to 64 KiB, including the escaped ZIP name.
		if len(utf16.Encode([]rune(name))) > 32767 || computeLfhSize(part) > 65536 {
			return nil, fmt.Errorf("msix: directory %q is too long for its marker", dir)
		}
		// Caller files retain their original ZIP spelling. Check both names so
		// e.g. an authored "A%20B" cannot collide with a marker under "A B".
		for _, path := range []string{name, part} {
			k := windowsPathKey(path)
			if owner, ok := dirs[k]; ok {
				return nil, fmt.Errorf("msix: marker %q conflicts with directory required by %q", path, owner)
			}
			for ; k != ""; k = parentKey(k) {
				if owner, ok := owners[k]; ok {
					return nil, fmt.Errorf("msix: marker %q conflicts with file %q", path, owner)
				}
			}
		}
		markers = append(markers, fileEntry{packagePath: name, markerPart: part})
	}
	return markers, nil
}

func (c *buildCtx) preparePayload(f fileEntry) (*compressedEntry, error) {
	if f.markerPart == "" {
		return c.compress(f.packagePath, f.source, false)
	}
	// The SDK emits a File with zero Blocks for an empty stream. Preserve
	// the historical empty-block hash for caller-supplied empty files.
	return &compressedEntry{
		name:        f.markerPart,
		method:      zip.Store,
		lfhSize:     computeLfhSize(f.markerPart),
		source:      bytesFileSource{},
		contentHash: sha256.Sum256(nil),
	}, nil
}
