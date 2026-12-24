package lockcas

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewedZIPHeaders(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range []string{"first", "second"} {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("fixture")); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.SetComment("fixture comment"); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	original := buf.Bytes()
	le := binary.LittleEndian
	end := bytes.LastIndex(original, []byte("PK\x05\x06"))
	dir := int(le.Uint32(original[end+16:]))
	secondHeader := bytes.Index(original[30:dir], []byte("PK\x03\x04")) + 30
	secondDir := dir + 46 + int(le.Uint16(original[dir+28:])) + int(le.Uint16(original[dir+30:])) + int(le.Uint16(original[dir+32:]))
	for _, tc := range []struct {
		name, want string
		edit       func([]byte) []byte
	}{
		{"valid", "", func(b []byte) []byte { return b }},
		{"prefixed", "", func(b []byte) []byte { return append([]byte("prefix"), b...) }},
		{"wrong local name", "local header name differs", func(b []byte) []byte { b[30] = 'x'; return b }},
		{"overlap", "overlapping ZIP entries", func(b []byte) []byte { le.PutUint32(b[dir+20:], uint32(secondHeader-35+1)); return b }},
		{"directory overlap", "overlaps central directory", func(b []byte) []byte { le.PutUint32(b[secondDir+20:], uint32(dir-secondHeader)); return b }},
		{"ZIP64 offset", "", func(b []byte) []byte {
			// Force the central-directory offset into its ZIP64 extra field
			// while retaining the original small local header and payload.
			extra := make([]byte, 12)
			le.PutUint16(extra, 1)
			le.PutUint16(extra[2:], 8)
			le.PutUint64(extra[4:], uint64(le.Uint32(b[dir+42:])))
			le.PutUint32(b[dir+42:], 0xffffffff)
			le.PutUint16(b[dir+30:], le.Uint16(b[dir+30:])+uint16(len(extra)))
			le.PutUint32(b[end+12:], le.Uint32(b[end+12:])+uint32(len(extra)))
			insert := dir + 46 + int(le.Uint16(b[dir+28:]))
			return bytes.Join([][]byte{b[:insert], extra, b[insert:]}, nil)
		}},
		{"ZIP64 end", "", func(b []byte) []byte {
			end64 := make([]byte, 56)
			copy(end64, "PK\x06\x06")
			le.PutUint64(end64[4:], 44)
			le.PutUint64(end64[24:], 2)
			le.PutUint64(end64[32:], 2)
			le.PutUint64(end64[40:], uint64(end-dir))
			le.PutUint64(end64[48:], uint64(dir))
			loc := make([]byte, 20)
			copy(loc, "PK\x06\x07")
			le.PutUint64(loc[8:], uint64(end))
			le.PutUint32(loc[16:], 1)
			le.PutUint16(b[end+8:], 0xffff)
			le.PutUint16(b[end+10:], 0xffff)
			le.PutUint32(b[end+12:], 0xffffffff)
			le.PutUint32(b[end+16:], 0xffffffff)
			return bytes.Join([][]byte{b[:end], end64, loc, b[end:]}, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input.zip")
			if err := os.WriteFile(path, tc.edit(bytes.Clone(original)), 0600); err != nil {
				t.Fatal(err)
			}
			file, _, err := OpenReviewedZIP(path)
			if file != nil {
				file.Close()
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}
