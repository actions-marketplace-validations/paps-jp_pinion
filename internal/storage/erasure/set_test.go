// SPDX-License-Identifier: MIT OR Apache-2.0

package erasure

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paps-jp/pinion/internal/storage"
	"github.com/paps-jp/pinion/internal/storage/drive"
)

// flaky wraps a drive and fails every call while off is set; ReadFile
// waits slow nanoseconds first.
type flaky struct {
	drive.Drive
	off  atomic.Bool
	slow atomic.Int64
}

func (f *flaky) check() error {
	if f.off.Load() {
		return drive.ErrOffline
	}
	return nil
}

func (f *flaky) ReadFile(ctx context.Context, p string) ([]byte, error) {
	if d := f.slow.Load(); d > 0 {
		time.Sleep(time.Duration(d))
	}
	if err := f.check(); err != nil {
		return nil, err
	}
	return f.Drive.ReadFile(ctx, p)
}
func (f *flaky) WriteFile(ctx context.Context, p string, b []byte) error {
	if err := f.check(); err != nil {
		return err
	}
	return f.Drive.WriteFile(ctx, p, b)
}
func (f *flaky) Create(ctx context.Context, p string) (io.WriteCloser, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	return f.Drive.Create(ctx, p)
}
func (f *flaky) Open(ctx context.Context, p string, off, n int64) (io.ReadCloser, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	return f.Drive.Open(ctx, p, off, n)
}
func (f *flaky) Rename(ctx context.Context, a, b string) error {
	if err := f.check(); err != nil {
		return err
	}
	return f.Drive.Rename(ctx, a, b)
}
func (f *flaky) Remove(ctx context.Context, p string) error {
	if err := f.check(); err != nil {
		return err
	}
	return f.Drive.Remove(ctx, p)
}
func (f *flaky) List(ctx context.Context, p string) ([]drive.Entry, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	return f.Drive.List(ctx, p)
}
func (f *flaky) Stat(ctx context.Context, p string) (drive.FileInfo, error) {
	if err := f.check(); err != nil {
		return drive.FileInfo{}, err
	}
	return f.Drive.Stat(ctx, p)
}

type rig struct {
	t      *testing.T
	dirs   []string
	drives []*flaky
	set    *Set
	parity int
	// inlineMax is Options.InlineMax. The rig turns inline data off by
	// default so that small test objects exercise the erasure-coded data
	// files; inline_test.go turns it on.
	inlineMax int64
	// sha256 is Options.SHA256 (new shard files hashed with SHA-256).
	sha256 bool
	// distributed is Options.Distributed (drives shared with other nodes).
	distributed bool
	// now is Options.Now (nil: the clock).
	now func() time.Time
	// metaVersion is Options.MetaVersion (nil: this build's).
	metaVersion func() int
}

// options returns the Options open uses.
func (r *rig) options() Options {
	return Options{Parity: r.parity, BlockSize: 1000, InlineMax: r.inlineMax, SHA256: r.sha256,
		Distributed: r.distributed, Now: r.now, MetaVersion: r.metaVersion}
}

// reopen opens the set again on the rig's drives as they are (a drive
// switched off stays off), as a restarting node does.
func (r *rig) reopen() {
	r.t.Helper()
	ds := make([]drive.Drive, len(r.drives))
	for i, d := range r.drives {
		ds[i] = d
	}
	s, err := Open(context.Background(), 0, ds, r.options())
	if err != nil {
		r.t.Fatal(err)
	}
	r.set = s
}

func newRig(t *testing.T, n, parity int) *rig {
	t.Helper()
	r := &rig{t: t, parity: parity, inlineMax: -1}
	base := t.TempDir()
	for i := 0; i < n; i++ {
		r.dirs = append(r.dirs, filepath.Join(base, "d"+string(rune('a'+i))))
	}
	r.open()
	return r
}

func (r *rig) open() {
	r.t.Helper()
	ctx := context.Background()
	r.drives = nil
	ds := make([]drive.Drive, len(r.dirs))
	for i, dir := range r.dirs {
		l, err := drive.NewLocal(dir, false)
		if err != nil {
			r.t.Fatal(err)
		}
		f := &flaky{Drive: l}
		r.drives = append(r.drives, f)
		ds[i] = f
	}
	if _, err := LoadPool(ctx, ds, len(ds), r.parity); err != nil {
		r.t.Fatal(err)
	}
	s, err := Open(ctx, 0, ds, r.options())
	if err != nil {
		r.t.Fatal(err)
	}
	r.set = s
}

func (r *rig) put(bucket, key string, data []byte) storage.ObjectInfo {
	r.t.Helper()
	oi, err := r.set.PutObject(context.Background(), bucket, key, bytes.NewReader(data), storage.PutOptions{})
	if err != nil {
		r.t.Fatalf("put %s: %v", key, err)
	}
	return oi
}

func (r *rig) get(bucket, key, vid string, off, n int64) ([]byte, error) {
	o, err := r.set.OpenObject(context.Background(), bucket, key, vid)
	if err != nil {
		return nil, err
	}
	if n < 0 {
		n = o.Info().Size - off
	}
	rd, err := o.Reader(off, n)
	if err != nil {
		return nil, err
	}
	defer rd.Close()
	return io.ReadAll(rd)
}

// getCopy reads like get, through io.Copy: the WriteTo path a GET takes.
func (r *rig) getCopy(bucket, key string, off, n int64) ([]byte, error) {
	o, err := r.set.OpenObject(context.Background(), bucket, key, "")
	if err != nil {
		return nil, err
	}
	rd, err := o.Reader(off, n)
	if err != nil {
		return nil, err
	}
	defer rd.Close()
	if _, ok := rd.(io.WriterTo); !ok {
		r.t.Fatalf("%T does not implement io.WriterTo", rd)
	}
	var b bytes.Buffer
	_, err = io.Copy(&b, rd)
	return b.Bytes(), err
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(int64(n))).Read(b)
	return b
}

func TestPutGetSurvivesParityLoss(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ n, parity int }{{2, 1}, {4, 2}, {6, 2}, {8, 4}} {
		r := newRig(t, tc.n, tc.parity)
		if err := r.set.MakeBucket(ctx, "b"); err != nil {
			t.Fatal(err)
		}
		objs := map[string][]byte{}
		for i, size := range []int{0, 1, 999, 1000, 1001, 5432} {
			key := "k" + string(rune('0'+i))
			objs[key] = random(size)
			oi := r.put("b", key, objs[key])
			if oi.Size != int64(size) {
				t.Fatalf("size %d", oi.Size)
			}
		}
		// Lose `parity` drives: everything stays readable, including ranges.
		for i := 0; i < tc.parity; i++ {
			r.drives[i*2%tc.n].off.Store(true)
		}
		for key, data := range objs {
			got, err := r.get("b", key, "", 0, -1)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("%d+%d %s: %v", tc.n-tc.parity, tc.parity, key, err)
			}
			if len(data) > 10 {
				got, err := r.get("b", key, "", 3, int64(len(data)-7))
				if err != nil || !bytes.Equal(got, data[3:len(data)-4]) {
					t.Fatalf("range %s: %v", key, err)
				}
			}
		}
		// Writes still reach the write quorum with parity drives down when k > m.
		k := tc.n - tc.parity
		_, wq := quorums(k, tc.parity)
		_, err := r.set.PutObject(ctx, "b", "new", bytes.NewReader([]byte("x")), storage.PutOptions{})
		if tc.n-tc.parity >= wq {
			if err != nil {
				t.Fatalf("%d+%d: write with %d drives down: %v", k, tc.parity, tc.parity, err)
			}
		} else if !errors.Is(err, storage.ErrWriteQuorum) {
			t.Fatalf("%d+%d: want write quorum error, got %v", k, tc.parity, err)
		}
		// One more drive down: reads fail with a quorum error.
		for _, d := range r.drives {
			if !d.off.Load() {
				d.off.Store(true)
				break
			}
		}
		if _, err := r.get("b", "k5", "", 0, -1); !errors.Is(err, storage.ErrReadQuorum) {
			t.Fatalf("%d+%d: want read quorum error, got %v", k, tc.parity, err)
		}
	}
}

func TestBitrotDetected(t *testing.T) {
	r := newRig(t, 4, 2)
	ctx := context.Background()
	r.set.MakeBucket(ctx, "b")
	data := random(4321)
	var partial atomic.Int32
	r.set.opts.OnPartial = func(string, string) { partial.Add(1) }
	r.put("b", "obj", data)
	// Flip a byte in every shard file of two drives.
	for _, dir := range r.dirs[:2] {
		filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
			if err == nil && strings.HasPrefix(fi.Name(), "d-") {
				b, _ := os.ReadFile(p)
				b[len(b)-1] ^= 1
				os.WriteFile(p, b, 0o644)
			}
			return nil
		})
	}
	got, err := r.get("b", "obj", "", 0, -1)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read with bitrot: %v", err)
	}
	if partial.Load() == 0 {
		t.Fatal("bitrot was not reported for healing")
	}
}

func TestVersioningAndReload(t *testing.T) {
	r := newRig(t, 4, 2)
	ctx := context.Background()
	r.set.MakeBucket(ctx, "b")
	if err := r.set.PutBucketConfig(ctx, "b", storage.BucketConfig{Versioning: storage.VersioningEnabled}); err != nil {
		t.Fatal(err)
	}
	v1 := r.put("b", "k", []byte("one"))
	v2 := r.put("b", "k", []byte("two"))
	del, err := r.set.DeleteObject(ctx, "b", "k", storage.DeleteOptions{})
	if err != nil || !del.DeleteMarker {
		t.Fatalf("delete: %+v %v", del, err)
	}
	if _, err := r.get("b", "k", "", 0, -1); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("latest is a delete marker: %v", err)
	}
	r.drives[3].off.Store(true)
	// Restart with one drive down: buckets, config and versions come back.
	r.open()
	r.drives[3].off.Store(true)
	vs, err := r.set.ListVersions(ctx, "b", "k")
	if err != nil || len(vs) != 3 {
		t.Fatalf("versions after reload: %d %v", len(vs), err)
	}
	for vid, want := range map[string]string{v1.VersionID: "one", v2.VersionID: "two"} {
		got, err := r.get("b", "k", vid, 0, -1)
		if err != nil || string(got) != want {
			t.Fatalf("version %s: %q %v", vid, got, err)
		}
	}
	keys, _ := r.set.ListKeys(ctx, "b", "", "", 10, true)
	if len(keys) != 1 || !keys[0].DeleteMarker {
		t.Fatalf("index after reload: %+v", keys)
	}
	cfg, _ := r.set.GetBucketConfig(ctx, "b")
	if cfg.Versioning != storage.VersioningEnabled {
		t.Fatalf("config after reload: %+v", cfg)
	}
	// Remove every version permanently: the key disappears.
	for _, v := range vs {
		if _, err := r.set.DeleteObject(ctx, "b", "k", storage.DeleteOptions{VersionID: v.VersionID}); err != nil {
			t.Fatal(err)
		}
	}
	if empty, _ := r.set.BucketEmpty(ctx, "b"); !empty {
		t.Fatal("bucket not empty after removing all versions")
	}
}

func TestMultipart(t *testing.T) {
	r := newRig(t, 6, 2)
	ctx := context.Background()
	r.set.MakeBucket(ctx, "b")
	u, err := r.set.NewMultipartUpload(ctx, "b", "big", storage.PutOptions{ContentType: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	p1 := random(storage.MinPartSize)
	p2 := random(1234)
	var req []storage.CompletePart
	for i, data := range [][]byte{p1, p2} {
		pi, err := r.set.PutObjectPart(ctx, "b", "big", u.UploadID, i+1, bytes.NewReader(data), storage.PartOptions{})
		if err != nil {
			t.Fatal(err)
		}
		req = append(req, storage.CompletePart{Number: i + 1, ETag: pi.ETag})
	}
	// Restart in the middle of the upload.
	r.open()
	parts, err := r.set.ListParts(ctx, "b", "big", u.UploadID)
	if err != nil || len(parts) != 2 {
		t.Fatalf("parts after reload: %v %v", parts, err)
	}
	r.drives[0].off.Store(true)
	oi, err := r.set.CompleteMultipartUpload(ctx, "b", "big", u.UploadID, req, storage.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(oi.ETag, "-2") || oi.Size != int64(len(p1)+len(p2)) {
		t.Fatalf("complete: %+v", oi)
	}
	r.drives[0].off.Store(false)
	// Drive 0 missed the commit; with drive 5 down too, 4 of 6 shards remain.
	r.drives[5].off.Store(true)
	want := append(append([]byte(nil), p1...), p2...)
	got, err := r.get("b", "big", "", 0, -1)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read multipart: %v", err)
	}
	got, err = r.get("b", "big", "", int64(len(p1))-5, 10)
	if err != nil || !bytes.Equal(got, want[len(p1)-5:len(p1)+5]) {
		t.Fatalf("read across parts: %v", err)
	}
	for _, rg := range [][2]int{{0, len(want)}, {len(p1) - 5, 10}, {7, len(p1)}, {len(p1) + 3, len(p2) - 3}} {
		got, err := r.getCopy("b", "big", int64(rg[0]), int64(rg[1]))
		if err != nil || !bytes.Equal(got, want[rg[0]:rg[0]+rg[1]]) {
			t.Fatalf("copy range %v: %d bytes, %v", rg, len(got), err)
		}
	}
}

func TestLoadPoolChecks(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	var ds []drive.Drive
	for i := 0; i < 4; i++ {
		l, _ := drive.NewLocal(filepath.Join(base, string(rune('a'+i))), false)
		ds = append(ds, l)
	}
	pf, err := LoadPool(ctx, ds, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	// Same drives again: same deployment.
	pf2, err := LoadPool(ctx, ds, 4, 2)
	if err != nil || pf2.DeploymentID != pf.DeploymentID {
		t.Fatalf("reload: %v", err)
	}
	// Swapped order is refused.
	sw := []drive.Drive{ds[1], ds[0], ds[2], ds[3]}
	if _, err := LoadPool(ctx, sw, 4, 2); err == nil || !strings.Contains(err.Error(), "order") {
		t.Fatalf("swapped drives: %v", err)
	}
	// A replaced (empty) drive is formatted with its old identity.
	os.RemoveAll(filepath.Join(base, "c"))
	l, _ := drive.NewLocal(filepath.Join(base, "c"), false)
	ds[2] = l
	pf3, err := LoadPool(ctx, ds, 4, 2)
	if err != nil || len(pf3.Fresh) != 1 || pf3.Fresh[0] != 2 {
		t.Fatalf("replaced drive: %+v %v", pf3, err)
	}
	// Wrong set size.
	if _, err := LoadPool(ctx, ds, 2, 1); err == nil {
		t.Fatal("different set size accepted")
	}
	// MinIO data.
	m, _ := drive.NewLocal(filepath.Join(base, "minio"), false)
	m.WriteFile(ctx, ".minio.sys/format.json", []byte("{}"))
	if _, err := LoadPool(ctx, []drive.Drive{m, ds[1]}, 2, 1); !errors.Is(err, ErrMinIOData) {
		t.Fatalf("minio data: %v", err)
	}
}

func TestSetSize(t *testing.T) {
	for n, want := range map[int]int{2: 2, 4: 4, 6: 6, 8: 8, 12: 12, 16: 16, 32: 16, 24: 12, 20: 10} {
		if got, err := SetSize(n); err != nil || got != want {
			t.Fatalf("SetSize(%d) = %d %v, want %d", n, got, err, want)
		}
	}
	if _, err := SetSize(17); err == nil {
		t.Fatal("17 drives accepted")
	}
}

// ReloadAll rebuilds the listing from the drives while writes go on: a key
// written meanwhile must stay in the listing.
func TestReloadAllKeepsConcurrentWrites(t *testing.T) {
	r := newRig(t, 4, 2)
	ctx := context.Background()
	if err := r.set.MakeBucket(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		r.put("b", fmt.Sprintf("seed/%03d", i), []byte("x"))
	}
	// A fixed number of writes, with reloads until they are done: an
	// unbounded writer makes every reload slower than the last (it reads all
	// the keys), which took minutes under -race.
	const n = 400
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < n; i++ {
			if _, err := r.set.PutObject(ctx, "b", fmt.Sprintf("live/%05d", i), strings.NewReader("y"), storage.PutOptions{}); err != nil {
				t.Errorf("put: %v", err)
			}
		}
	}()
	for writing := true; writing; {
		if err := r.set.ReloadAll(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
			writing = false
		default:
		}
	}
	keys, err := r.set.ListKeys(ctx, "b", "live/", "", n+10, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != n {
		t.Fatalf("the listing has %d of the %d keys written during the reloads", len(keys), n)
	}
}
