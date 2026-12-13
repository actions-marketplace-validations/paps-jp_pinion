// SPDX-License-Identifier: MIT OR Apache-2.0

package erasure

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	ec "github.com/paps-jp/pinion/internal/erasure"
	"github.com/paps-jp/pinion/internal/storage"
	"github.com/paps-jp/pinion/internal/storage/drive"
	"github.com/paps-jp/pinion/internal/storage/objmeta"
	"github.com/paps-jp/pinion/internal/topology"
)

// shardWriters opens one temporary file per drive and returns the writers
// indexed by shard (Dist maps drive position -> shard).
type shardWriters struct {
	files []io.WriteCloser // by drive position
	errs  []error          // by drive position
	path  string
}

func (s *Set) openShardWriters(ctx context.Context, path string) *shardWriters {
	sw := &shardWriters{files: make([]io.WriteCloser, len(s.drives)), path: path}
	sw.errs = s.each(ctx, func(p int, d drive.Drive) error {
		f, err := d.Create(ctx, path)
		if err != nil {
			return err
		}
		sw.files[p] = f
		return nil
	})
	return sw
}

func (sw *shardWriters) byShard(e objmeta.EC) []io.Writer {
	ws := make([]io.Writer, len(sw.files))
	for p, f := range sw.files {
		if f != nil && sw.errs[p] == nil {
			ws[e.Dist[p]] = f
		}
	}
	return ws
}

// close closes every writer and merges the encoder errors (by shard).
func (sw *shardWriters) close(e objmeta.EC, shardErrs []error) {
	for p, f := range sw.files {
		if f == nil {
			continue
		}
		if shardErrs != nil && shardErrs[e.Dist[p]] != nil && sw.errs[p] == nil {
			sw.errs[p] = shardErrs[e.Dist[p]]
		}
		if err := f.Close(); err != nil && sw.errs[p] == nil {
			sw.errs[p] = err
		}
	}
}

func (s *Set) removeAll(ctx context.Context, path string) {
	s.each(ctx, func(_ int, d drive.Drive) error { return d.Remove(ctx, path) })
}

// encodeTo streams r into a temporary shard file on every drive. It returns
// the size, MD5 and the per-drive errors.
func (s *Set) encodeTo(ctx context.Context, r io.Reader, e objmeta.EC, path string) (int64, string, []error, error) {
	c, err := s.coder(e.K, e.M)
	if err != nil {
		return 0, "", nil, err
	}
	lay, err := layoutOf(e, 0)
	if err != nil {
		return 0, "", nil, err
	}
	_, wq := quorums(e.K, e.M)
	sw := s.openShardWriters(ctx, path)
	res, err := c.EncodeStream(r, sw.byShard(e), int(e.BlockSize), wq, lay.Hash)
	sw.close(e, res.Errs)
	if err == nil && countNil(sw.errs) < wq {
		err = storage.ErrWriteQuorum
	}
	if err != nil {
		s.removeAll(ctx, path)
		if errors.Is(err, ec.ErrTooFewShards) {
			err = storage.ErrWriteQuorum
		}
		return 0, "", nil, err
	}
	return res.Size, hex.EncodeToString(res.MD5), sw.errs, nil
}

func (s *Set) PutObject(ctx context.Context, bucketName, key string, r io.Reader, opts storage.PutOptions) (storage.ObjectInfo, error) {
	b, err := s.getBucket(bucketName)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	limit := s.inlineMax
	if s.metaVersion() < objmeta.MetaVersionInline {
		limit = 0 // a node of the deployment cannot read inline data
	}
	data, rest, inline, err := objmeta.ReadInline(r, limit)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	if inline {
		return s.putInline(ctx, b, key, data, opts)
	}
	e := s.ecFor(key)
	tmp := tmpDir + "/up-" + topology.NewID()
	size, md5hex, dataErrs, err := s.encodeTo(ctx, rest, e, tmp)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	defer s.removeAll(ctx, tmp) // no-op once moved
	var sums map[string]string
	if opts.Checksums != nil {
		sums = opts.Checksums()
	}
	file := dataPrefix + topology.NewID()
	v := objmeta.Version{
		Size: size, ETag: md5hex, ModTime: s.now(),
		ContentType: opts.ContentType, UserMeta: opts.UserMeta, SysMeta: opts.SysMeta,
		Checksums: sums, Tags: opts.Tags,
		Parts: []objmeta.PartRef{{N: 1, Size: size, ETag: md5hex, File: file}},
		EC:    &e,
	}
	objmeta.LockOptions(&v, opts)
	objmeta.EncryptionOptions(&v, opts)
	if len(sums) > 0 {
		v.ChecksumType = "FULL_OBJECT"
	}
	unlock, err := s.lock(ctx, bucketName, key)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	defer unlock()
	return s.commitLocked(ctx, b, key, v, opts, []move{{src: tmp, dst: file}}, dataErrs)
}

// putInline stores a small object inside meta.json: every drive holds the
// same metadata, with a full copy of the data.
func (s *Set) putInline(ctx context.Context, b *bucket, key string, data []byte, opts storage.PutOptions) (storage.ObjectInfo, error) {
	sum := md5.Sum(data)
	md5hex := hex.EncodeToString(sum[:])
	var sums map[string]string
	if opts.Checksums != nil {
		sums = opts.Checksums()
	}
	size := int64(len(data))
	v := objmeta.Version{
		Size: size, ETag: md5hex, ModTime: s.now(),
		ContentType: opts.ContentType, UserMeta: opts.UserMeta, SysMeta: opts.SysMeta,
		Checksums: sums, Tags: opts.Tags,
		Parts: []objmeta.PartRef{{N: 1, Size: size, ETag: md5hex}},
	}
	v.SetInline(data)
	objmeta.LockOptions(&v, opts)
	objmeta.EncryptionOptions(&v, opts)
	if len(sums) > 0 {
		v.ChecksumType = "FULL_OBJECT"
	}
	unlock, err := s.lock(ctx, b.info.Name, key)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	defer unlock()
	oi, err := s.commitLocked(ctx, b, key, v, opts, nil, nil)
	if errors.Is(err, storage.ErrReadQuorum) {
		// Too few drives to read the current metadata are too few to
		// write (the write quorum is never below the read quorum).
		err = storage.ErrWriteQuorum
	}
	return oi, err
}

// spillInline erasure-codes the inline data of v into a data file (the key
// holds too much inline data already) and returns the move and the per-drive
// write errors.
func (s *Set) spillInline(ctx context.Context, key string, v *objmeta.Version) ([]move, []error, error) {
	e := s.ecFor(key)
	tmp := tmpDir + "/up-" + topology.NewID()
	_, _, dataErrs, err := s.encodeTo(ctx, bytes.NewReader(v.Inline), e, tmp)
	if err != nil {
		return nil, nil, err
	}
	file := dataPrefix + topology.NewID()
	v.Parts[0].File = file
	v.EC = &e
	v.Inline, v.InlineCRC = nil, ""
	return []move{{src: tmp, dst: file}}, dataErrs, nil
}

// move renames a temporary file into the object directory.
type move struct{ src, dst string }

// commitLocked installs v as the newest version of key. moves are applied on
// every drive whose data write succeeded (dataErrs[p] == nil) before the new
// metadata is written. The caller holds the key lock.
func (s *Set) commitLocked(ctx context.Context, b *bucket, key string, v objmeta.Version, opts storage.PutOptions, moves []move, dataErrs []error) (storage.ObjectInfo, error) {
	st, err := s.readMeta(ctx, b.info.Name, key)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	m := st.m
	if v.IsInline() && objmeta.InlineBytes(m)+int64(len(v.Inline)) > objmeta.InlineKeyMax {
		if moves, dataErrs, err = s.spillInline(ctx, key, &v); err != nil {
			return storage.ObjectInfo{}, err
		}
		defer s.removeAll(ctx, moves[0].src) // no-op once moved
	}
	wq := s.writeQuorum()
	if v.EC != nil {
		_, wq = quorums(v.EC.K, v.EC.M)
	}
	v, removed, err := objmeta.ApplyPut(m, v, b.versioning(), opts)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	dir := objDir(b.info.Name, key)
	errs, _, err := s.writeMeta(ctx, b.info.Name, m, func(p int, d drive.Drive) error {
		if dataErrs != nil && dataErrs[p] != nil {
			return nil // metadata only; the shard is rebuilt by healing
		}
		for _, mv := range moves {
			if err := d.Rename(ctx, mv.src, dir+"/"+mv.dst); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	// Count drives that hold both the data and the metadata.
	good := 0
	for p, e := range errs {
		if e == nil && (dataErrs == nil || dataErrs[p] == nil) {
			good++
		}
	}
	if good < wq {
		s.restoreMeta(ctx, b.info.Name, key, st.vote, errs)
		for p, e := range errs {
			if e == nil {
				for _, mv := range moves {
					_ = s.drives[p].Remove(ctx, dir+"/"+mv.dst)
				}
			}
		}
		return storage.ObjectInfo{}, storage.ErrWriteQuorum
	}
	if good < len(s.drives) {
		s.partial(b.info.Name, key)
	}
	b.put(objmeta.EntryOf(m))
	s.removeData(ctx, dir, objmeta.UnreferencedFiles(removed, m.Versions))
	s.changed(b.info.Name, key)
	return v.Info(b.info.Name, key, true), nil
}

func (s *Set) removeData(ctx context.Context, dir string, files []string) {
	if len(files) == 0 {
		return
	}
	s.each(ctx, func(_ int, d drive.Drive) error {
		for _, f := range files {
			_ = d.Remove(ctx, dir+"/"+f)
		}
		return nil
	})
}

// commitMetaLocked writes m (already modified) and checks the quorum.
func (s *Set) commitMetaLocked(ctx context.Context, b *bucket, m *objmeta.Meta, prev fileVote) error {
	errs, _, err := s.writeMeta(ctx, b.info.Name, m, nil)
	if err != nil {
		return err
	}
	if countNil(errs) < s.writeQuorum() {
		s.restoreMeta(ctx, b.info.Name, m.Key, prev, errs)
		return storage.ErrWriteQuorum
	}
	if countNil(errs) < len(s.drives) {
		s.partial(b.info.Name, m.Key)
	}
	if len(m.Versions) == 0 {
		b.del(m.Key)
	} else {
		b.put(objmeta.EntryOf(m))
	}
	s.changed(b.info.Name, m.Key)
	return nil
}

func (s *Set) statVersion(ctx context.Context, bucketName, key, vid string) (*objmeta.Meta, *objmeta.Version, bool, error) {
	b, err := s.getBucket(bucketName)
	if err != nil {
		return nil, nil, false, err
	}
	if _, ok := b.idx.Get(key); !ok {
		if vid != "" {
			return nil, nil, false, storage.ErrVersionNotFound
		}
		return nil, nil, false, storage.ErrObjectNotFound
	}
	m, err := s.readMetaEarly(ctx, bucketName, key)
	if err != nil {
		return nil, nil, false, err
	}
	v, latest, err := objmeta.FindVersion(m, vid)
	if err != nil {
		return nil, nil, false, err
	}
	if v.DeleteMarker {
		return m, v, latest, &storage.DeleteMarkerError{VersionID: v.VersionID}
	}
	return m, v, latest, nil
}

func (s *Set) StatObject(ctx context.Context, bucketName, key, vid string) (storage.ObjectInfo, error) {
	_, v, latest, err := s.statVersion(ctx, bucketName, key, vid)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	return v.Info(bucketName, key, latest), nil
}

func (s *Set) OpenObject(ctx context.Context, bucketName, key, vid string) (storage.Object, error) {
	_, v, latest, err := s.statVersion(ctx, bucketName, key, vid)
	if err != nil {
		return nil, err
	}
	if v.IsInline() {
		data, err := v.InlineData()
		if err != nil {
			return nil, fmt.Errorf("object %s/%s: %w", bucketName, key, err)
		}
		return &object{s: s, info: v.Info(bucketName, key, latest), bucket: bucketName, key: key, inline: data, isInline: true}, nil
	}
	if v.EC == nil {
		return nil, fmt.Errorf("object %s/%s version %s has no erasure information", bucketName, key, v.VersionID)
	}
	return &object{s: s, info: v.Info(bucketName, key, latest), bucket: bucketName, key: key,
		dir: objDir(bucketName, key), parts: v.Parts, ec: *v.EC}, nil
}

func (s *Set) ListVersions(ctx context.Context, bucketName, key string) ([]storage.ObjectInfo, error) {
	b, err := s.getBucket(bucketName)
	if err != nil {
		return nil, err
	}
	if _, ok := b.idx.Get(key); !ok {
		return nil, nil
	}
	m, err := s.readMetaEarly(ctx, bucketName, key)
	if err != nil {
		return nil, err
	}
	out := make([]storage.ObjectInfo, len(m.Versions))
	for i := range m.Versions {
		out[i] = m.Versions[i].Info(bucketName, key, i == 0)
	}
	return out, nil
}

func (s *Set) DeleteObject(ctx context.Context, bucketName, key string, opts storage.DeleteOptions) (storage.DeleteResult, error) {
	b, err := s.getBucket(bucketName)
	if err != nil {
		return storage.DeleteResult{}, err
	}
	unlock, err := s.lock(ctx, bucketName, key)
	if err != nil {
		return storage.DeleteResult{}, err
	}
	defer unlock()
	st, err := s.readMeta(ctx, bucketName, key)
	if err != nil {
		return storage.DeleteResult{}, err
	}
	res, removed, err := objmeta.ApplyDelete(st.m, b.versioning(), opts, s.now())
	if err != nil {
		return storage.DeleteResult{}, err
	}
	if err := s.commitMetaLocked(ctx, b, st.m, st.vote); err != nil {
		return storage.DeleteResult{}, err
	}
	if len(st.m.Versions) > 0 {
		s.removeData(ctx, objDir(bucketName, key), objmeta.UnreferencedFiles(removed, st.m.Versions))
	}
	return res, nil
}

func (s *Set) PutObjectTags(ctx context.Context, bucketName, key, vid string, tags map[string]string) error {
	b, err := s.getBucket(bucketName)
	if err != nil {
		return err
	}
	unlock, err := s.lock(ctx, bucketName, key)
	if err != nil {
		return err
	}
	defer unlock()
	if _, ok := b.idx.Get(key); !ok {
		return storage.ErrObjectNotFound
	}
	st, err := s.readMeta(ctx, bucketName, key)
	if err != nil {
		return err
	}
	v, _, err := objmeta.FindVersion(st.m, vid)
	if err != nil {
		return err
	}
	if v.DeleteMarker {
		return &storage.DeleteMarkerError{VersionID: v.VersionID}
	}
	v.Tags = tags
	return s.commitMetaLocked(ctx, b, st.m, st.vote)
}

// SetReplicationStatus implements storage.SetBackend.
func (s *Set) SetReplicationStatus(ctx context.Context, bucketName, key, vid, status string) error {
	b, err := s.getBucket(bucketName)
	if err != nil {
		return err
	}
	unlock, err := s.lock(ctx, bucketName, key)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := s.readMeta(ctx, bucketName, key)
	if err != nil {
		return err
	}
	v, _, err := objmeta.FindVersion(st.m, vid)
	if err != nil {
		return err
	}
	if v.Replication == status {
		return nil
	}
	v.Replication = status
	return s.commitMetaLocked(ctx, b, st.m, st.vote)
}

// PutObjectLock implements storage.SetBackend.
func (s *Set) PutObjectLock(ctx context.Context, bucketName, key, vid string, u storage.LockUpdate) error {
	b, err := s.getBucket(bucketName)
	if err != nil {
		return err
	}
	unlock, err := s.lock(ctx, bucketName, key)
	if err != nil {
		return err
	}
	defer unlock()
	if _, ok := b.idx.Get(key); !ok {
		return storage.ErrObjectNotFound
	}
	st, err := s.readMeta(ctx, bucketName, key)
	if err != nil {
		return err
	}
	v, _, err := objmeta.FindVersion(st.m, vid)
	if err != nil {
		return err
	}
	if v.DeleteMarker {
		return &storage.DeleteMarkerError{VersionID: v.VersionID}
	}
	if u.Now.IsZero() {
		u.Now = s.now()
	}
	if err := u.Apply(&v.Retention, &v.LegalHold); err != nil {
		return err
	}
	return s.commitMetaLocked(ctx, b, st.m, st.vote)
}

func (s *Set) ListKeys(_ context.Context, bucketName, prefix, after string, limit int, includeDeleted bool) ([]storage.ObjectInfo, error) {
	b, err := s.getBucket(bucketName)
	if err != nil {
		return nil, err
	}
	es := b.idx.List(prefix, after, limit, includeDeleted)
	out := make([]storage.ObjectInfo, len(es))
	for i, e := range es {
		out[i] = e.Info(bucketName)
	}
	return out, nil
}

// ---------------------------------------------------------------- reading

type object struct {
	s      *Set
	info   storage.ObjectInfo
	bucket string
	key    string
	dir    string
	parts  []objmeta.PartRef
	ec     objmeta.EC
	// Inline data (no data files).
	inline   []byte
	isInline bool
}

func (o *object) Info() storage.ObjectInfo { return o.info }
func (o *object) Close() error             { return nil }

func (o *object) Reader(offset, length int64) (io.ReadCloser, error) {
	if offset < 0 || length < 0 || offset+length > o.info.Stored() {
		return nil, fmt.Errorf("invalid range %d+%d for size %d", offset, length, o.info.Stored())
	}
	if o.isInline {
		return io.NopCloser(bytes.NewReader(o.inline[offset : offset+length])), nil
	}
	return o.s.newPartsReader(context.Background(), o.bucket, o.key, o.dir, o.parts, o.ec, offset, length)
}

// newPartsReader reads a range across the erasure-coded part files in dir.
func (s *Set) newPartsReader(ctx context.Context, bucketName, key, dir string, parts []objmeta.PartRef, e objmeta.EC, offset, length int64) (io.ReadCloser, error) {
	c, err := s.coder(e.K, e.M)
	if err != nil {
		return nil, err
	}
	return &partsReader{s: s, ctx: ctx, c: c, bucket: bucketName, key: key, dir: dir, parts: parts, ec: e,
		offset: offset, remaining: length}, nil
}

type partsReader struct {
	s         *Set
	ctx       context.Context
	c         *ec.Coder
	bucket    string
	key       string
	dir       string
	parts     []objmeta.PartRef
	ec        objmeta.EC
	idx       int
	offset    int64 // within the remaining parts
	remaining int64
	cur       io.ReadCloser
	curLeft   int64
	reported  bool
}

func (r *partsReader) Read(p []byte) (int, error) {
	for {
		if r.remaining <= 0 {
			return 0, io.EOF
		}
		if r.cur != nil && r.curLeft > 0 {
			if int64(len(p)) > r.curLeft {
				p = p[:r.curLeft]
			}
			n, err := r.cur.Read(p)
			r.curLeft -= int64(n)
			r.remaining -= int64(n)
			if err == io.EOF {
				if r.curLeft > 0 {
					return n, io.ErrUnexpectedEOF
				}
				err = nil
			}
			return n, readErr(err)
		}
		if err := r.nextPart(); err != nil {
			return 0, err
		}
	}
}

// WriteTo writes the rest of the range to w; each part writes straight from
// its decoded blocks (see the erasure reader's WriteTo), without a copy
// through the buffer of io.Copy.
func (r *partsReader) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for r.remaining > 0 {
		if r.cur == nil || r.curLeft <= 0 {
			if err := r.nextPart(); err != nil {
				return total, err
			}
		}
		n, err := io.Copy(w, r.cur) // the part reader ends with the range
		total += n
		r.curLeft -= n
		r.remaining -= n
		if err != nil {
			return total, readErr(err)
		}
		if r.curLeft != 0 {
			return total, io.ErrUnexpectedEOF
		}
	}
	return total, nil
}

// readErr reports too few shards as a read quorum error.
func readErr(err error) error {
	if errors.Is(err, ec.ErrTooFewShards) {
		return fmt.Errorf("%w: %v", storage.ErrReadQuorum, err)
	}
	return err
}

// nextPart closes the current part and opens the one the range continues
// in.
func (r *partsReader) nextPart() error {
	if r.cur != nil {
		r.cur.Close()
		r.cur = nil
	}
	for {
		if r.idx >= len(r.parts) {
			return io.ErrUnexpectedEOF
		}
		part := r.parts[r.idx]
		r.idx++
		if r.offset >= part.Size {
			r.offset -= part.Size
			continue
		}
		n := min(part.Size-r.offset, r.remaining)
		rd, err := r.openPart(part, r.offset, n)
		if err != nil {
			return err
		}
		r.cur, r.curLeft = rd, n
		r.offset = 0
		return nil
	}
}

func (r *partsReader) openPart(part objmeta.PartRef, off, n int64) (io.ReadCloser, error) {
	pos := make([]int, len(r.ec.Dist)) // shard -> drive position
	for p, sh := range r.ec.Dist {
		pos[sh] = p
	}
	path := r.dir + "/" + part.File
	lay, err := layoutOf(r.ec, part.Size)
	if err != nil {
		return nil, err
	}
	return r.c.NewReader(ec.ReadOptions{
		Layout: lay,
		Offset: off, Length: n,
		Open: func(shard int, off, n int64) (io.ReadCloser, error) {
			return r.s.drives[pos[shard]].Open(r.ctx, path, off, n)
		},
		OnBad: func(int, error) {
			if !r.reported {
				r.reported = true
				r.s.partial(r.bucket, r.key)
			}
		},
	})
}

func (r *partsReader) Close() error {
	if r.cur != nil {
		return r.cur.Close()
	}
	return nil
}
