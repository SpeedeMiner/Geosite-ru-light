package lockcas

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
)

// archive/zip validates compressed data but trusts central-directory names.
// Match zipfile's local-name and non-overlap checks before extracting any
// reviewed input. Read only bounded ZIP metadata, not the archive payloads.
func OpenReviewedZIP(path string) (*os.File, *zip.Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil {
		var z *zip.Reader
		z, err = zip.NewReader(f, info.Size())
		if err == nil {
			err = validateZIPHeaders(f, info.Size(), z.File)
			if err == nil {
				return f, z, nil
			}
		}
	}
	f.Close()
	return nil, nil, err
}

func validateZIPHeaders(r io.ReaderAt, size int64, files []*zip.File) error {
	bad := fmt.Errorf("invalid ZIP directory or local header")
	le := binary.LittleEndian
	read := func(off int64, n int) ([]byte, error) {
		if off < 0 || int64(n) > size-off {
			return nil, bad
		}
		b := make([]byte, n)
		_, err := r.ReadAt(b, off)
		return b, err
	}
	tail, err := read(size-min(size, 65557), int(min(size, 65557)))
	if err != nil {
		return err
	}
	end := bytes.LastIndex(tail, []byte("PK\x05\x06"))
	if end < 0 || len(tail)-end < 22 {
		return bad
	}
	eocd := tail[end:]
	if int(le.Uint16(eocd[20:])) > len(eocd)-22 || le.Uint16(eocd[4:]) != 0 || le.Uint16(eocd[6:]) != 0 {
		return bad
	}
	dirEnd := size - int64(len(tail)-end)
	dirSize, dirOffset := uint64(le.Uint32(eocd[12:])), uint64(le.Uint32(eocd[16:]))
	count := uint64(le.Uint16(eocd[10:]))
	if loc, err := read(dirEnd-20, 20); err == nil && string(loc[:4]) == "PK\x06\x07" {
		// A ZIP64 end record may be used even for a small archive.
		if le.Uint32(loc[4:]) != 0 || le.Uint32(loc[16:]) != 1 || le.Uint64(loc[8:]) > uint64(dirEnd-20) {
			return bad
		}
		pos := int64(le.Uint64(loc[8:]))
		z64, err := read(pos, 56)
		if err != nil || string(z64[:4]) != "PK\x06\x06" || le.Uint32(z64[16:]) != 0 || le.Uint32(z64[20:]) != 0 || le.Uint64(z64[4:]) != uint64(dirEnd-20-pos-12) {
			return bad
		}
		dirEnd = pos
		count, dirSize, dirOffset = le.Uint64(z64[32:]), le.Uint64(z64[40:]), le.Uint64(z64[48:])
	}
	if count != uint64(len(files)) || dirSize > uint64(dirEnd) || dirOffset > uint64(dirEnd)-dirSize {
		return bad
	}
	dirStart := dirEnd - int64(dirSize)
	base := dirStart - int64(dirOffset)
	pos := dirStart
	type span struct{ start, end int64 }
	spans := make([]span, 0, len(files))
	for _, f := range files {
		h, err := read(pos, 46)
		if err != nil || string(h[:4]) != "PK\x01\x02" || le.Uint16(h[34:]) != 0 {
			return bad
		}
		n, x, c := int(le.Uint16(h[28:])), int(le.Uint16(h[30:])), int(le.Uint16(h[32:]))
		if int64(46+n+x+c) > dirEnd-pos {
			return bad
		}
		nameExtra, err := read(pos+46, n+x)
		if err != nil || string(nameExtra[:n]) != f.Name {
			return bad
		}
		pos += int64(46 + n + x + c)
		offset := uint64(le.Uint32(h[42:]))
		if offset == 0xffffffff {
			// ZIP64 extra fields are ordered uncompressed size, compressed
			// size, local header offset, only when the corresponding field
			// is saturated in the central directory.
			extra := nameExtra[n:]
			found := false
			for len(extra) >= 4 {
				tag, length := le.Uint16(extra), int(le.Uint16(extra[2:]))
				extra = extra[4:]
				if length > len(extra) {
					return bad
				}
				if tag == 1 {
					skip := 0
					if le.Uint32(h[24:]) == 0xffffffff {
						skip += 8
					}
					if le.Uint32(h[20:]) == 0xffffffff {
						skip += 8
					}
					if length < skip+8 {
						return bad
					}
					offset = le.Uint64(extra[skip:])
					found = true
					break
				}
				extra = extra[length:]
			}
			if !found {
				return bad
			}
		}
		if offset > uint64(dirStart-base) {
			return bad
		}
		start := base + int64(offset)
		local, err := read(start, 30)
		if err != nil || string(local[:4]) != "PK\x03\x04" || le.Uint16(local[6:])&(1|1<<5|1<<6) != 0 || le.Uint16(local[8:]) != f.Method {
			return bad
		}
		localLen := int(le.Uint16(local[26:]))
		localName, err := read(start+30, localLen)
		if err != nil || string(localName) != f.Name {
			return fmt.Errorf("ZIP local header name differs from central directory")
		}
		body := start + int64(30+localLen+int(le.Uint16(local[28:])))
		actual, err := f.DataOffset()
		if err != nil || actual != body || body > dirStart || f.CompressedSize64 > uint64(dirStart-body) {
			return fmt.Errorf("ZIP entry overlaps central directory or has invalid offset")
		}
		spans = append(spans, span{start, body + int64(f.CompressedSize64)})
	}
	if pos != dirEnd {
		return bad
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	for i := 1; i < len(spans); i++ {
		if spans[i-1].end > spans[i].start {
			return fmt.Errorf("overlapping ZIP entries")
		}
	}
	return nil
}
