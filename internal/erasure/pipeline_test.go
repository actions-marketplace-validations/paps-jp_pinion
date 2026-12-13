// SPDX-License-Identifier: MIT OR Apache-2.0

package erasure

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"sync"
	"testing"
	"time"
)

func encodeFiles(t *testing.T, c *Coder, data []byte, bs int) [][]byte {
	t.Helper()
	n := c.k + c.m
	bufs := make([]*bytes.Buffer, n)
	ws := make([]io.Writer, n)
	for i := range bufs {
		bufs[i] = &bytes.Buffer{}
		ws[i] = bufs[i]
	}
	if _, err := c.EncodeStream(bytes.NewReader(data), ws, bs, n, HashCRC32C); err != nil {
		t.Fatal(err)
	}
	files := make([][]byte, n)
	for i, b := range bufs {
		files[i] = b.Bytes()
	}
	return files
}

// A shard that goes bad in a later block (while the next block is decoded in
// the background) is replaced by parity from that block on, and reported
// once; small reads see the same bytes.
func TestReaderLateBitrot(t *testing.T) {
	const bs = 4096
	c, _ := New(4, 2)
	data := make([]byte, 10*bs+123)
	rand.New(rand.NewSource(9)).Read(data)
	files := encodeFiles(t, c, data, bs)
	l := Layout{Size: int64(len(data)), K: 4, BlockSize: bs, Hash: HashCRC32C}
	files[0][l.ShardOffset(5)+int64(HashCRC32C.Size())+3] ^= 0x01 // block 5 of data shard 0
	var mu sync.Mutex
	var bad []int
	rd, err := c.NewReader(ReadOptions{
		Layout: l, Offset: 100, Length: int64(len(data)) - 200,
		Open: func(i int, off, n int64) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(files[i][off : off+n])), nil
		},
		OnBad: func(i int, err error) {
			mu.Lock()
			bad = append(bad, i)
			mu.Unlock()
			if !errors.Is(err, ErrBitrot) {
				t.Errorf("shard %d: %v, want bitrot", i, err)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	p := make([]byte, 777) // not aligned with shards or blocks
	for {
		n, err := rd.Read(p)
		got = append(got, p[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	rd.Close()
	if !bytes.Equal(got, data[100:len(data)-100]) {
		t.Fatal("data differs")
	}
	if len(bad) != 1 || bad[0] != 0 {
		t.Fatalf("bad shards %v, want [0]", bad)
	}
}

// slowCloser delays reads so Close happens while a block is being decoded.
type slowCloser struct {
	io.Reader
	closed *int32
	mu     *sync.Mutex
}

func (s slowCloser) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	return s.Reader.Read(p)
}

func (s slowCloser) Close() error {
	s.mu.Lock()
	*s.closed++
	s.mu.Unlock()
	return nil
}

// Closing in the middle waits for the background decode and closes every
// shard stream.
func TestReaderCloseDuringPrefetch(t *testing.T) {
	const bs = 4096
	c, _ := New(2, 2)
	data := make([]byte, 8*bs)
	files := encodeFiles(t, c, data, bs)
	var mu sync.Mutex
	var opened, closed int32
	rd, err := c.NewReader(ReadOptions{
		Layout: Layout{Size: int64(len(data)), K: 2, BlockSize: bs, Hash: HashCRC32C}, Length: int64(len(data)),
		Open: func(i int, off, n int64) (io.ReadCloser, error) {
			mu.Lock()
			opened++
			mu.Unlock()
			return slowCloser{Reader: bytes.NewReader(files[i][off : off+n]), closed: &closed, mu: &mu}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rd.Read(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	rd.Close()
	mu.Lock()
	defer mu.Unlock()
	if opened != 2 || closed != opened {
		t.Fatalf("opened %d streams, closed %d", opened, closed)
	}
}

// A writer that fails mid-stream is reported, the others receive every
// block, and EncodeStream does not return before the writers are done.
func TestEncodeStreamWriterFailsLate(t *testing.T) {
	const bs = 1000
	c, _ := New(2, 2)
	data := make([]byte, 20*bs)
	rand.New(rand.NewSource(4)).Read(data)
	ok := []*bytes.Buffer{{}, {}, {}}
	ws := []io.Writer{ok[0], &failAfter{n: 5 * (HashCRC32C.Size() + bs/2)}, ok[1], ok[2]}
	res, err := c.EncodeStream(bytes.NewReader(data), ws, bs, 3, HashCRC32C)
	if err != nil {
		t.Fatal(err)
	}
	if res.Errs[1] == nil || res.Healthy() != 3 {
		t.Fatalf("errs %v", res.Errs)
	}
	l := Layout{Size: int64(len(data)), K: 2, BlockSize: bs, Hash: HashCRC32C}
	for i, b := range ok {
		if int64(b.Len()) != l.ShardFileSize() {
			t.Fatalf("writer %d got %d bytes, want %d", i, b.Len(), l.ShardFileSize())
		}
	}
	if _, err := c.EncodeStream(bytes.NewReader(data), []io.Writer{ok[0], &failAfter{}, &failAfter{}, ok[2]}, bs, 3, HashCRC32C); !errors.Is(err, ErrTooFewShards) {
		t.Fatalf("want ErrTooFewShards, got %v", err)
	}
}

type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n < len(p) {
		return 0, errors.New("disk failed")
	}
	f.n -= len(p)
	return len(p), nil
}

// errWriter accepts limit bytes, then fails.
type errWriter struct {
	buf   bytes.Buffer
	limit int
}

var errWriteFailed = errors.New("write failed")

func (w *errWriter) Write(p []byte) (int, error) {
	if room := w.limit - w.buf.Len(); len(p) > room {
		w.buf.Write(p[:max(room, 0)])
		return max(room, 0), errWriteFailed
	}
	return w.buf.Write(p)
}

// WriteTo (io.Copy) gives the bytes Read gives, also after a partial Read,
// around a shard that goes bad, and stops at a block with too few shards or
// at a failing writer.
func TestReaderWriteTo(t *testing.T) {
	const bs = 4096
	c, _ := New(4, 2)
	data := make([]byte, 10*bs+123)
	rand.New(rand.NewSource(11)).Read(data)
	files := encodeFiles(t, c, data, bs)
	l := Layout{Size: int64(len(data)), K: 4, BlockSize: bs, Hash: HashCRC32C}
	hs := int64(HashCRC32C.Size())
	files[1][l.ShardOffset(3)+hs] ^= 0x01 // block 3 of data shard 1
	open := func(off, n int64) io.ReadCloser {
		rd, err := c.NewReader(ReadOptions{
			Layout: l, Offset: off, Length: n,
			Open: func(i int, off, n int64) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(files[i][off : off+n])), nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return rd
	}
	for _, rg := range [][2]int64{{0, int64(len(data))}, {100, int64(len(data)) - 200}, {bs - 1, 2}, {5 * bs, bs}, {7, 0}} {
		for _, first := range []int{0, 1, 777} { // bytes read with Read first
			rd := open(rg[0], rg[1])
			p := make([]byte, min(int64(first), rg[1]))
			if _, err := io.ReadFull(rd, p); err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			n, err := rd.(io.WriterTo).WriteTo(&b)
			rd.Close()
			got := append(p, b.Bytes()...)
			if err != nil || n != int64(b.Len()) || !bytes.Equal(got, data[rg[0]:rg[0]+rg[1]]) {
				t.Fatalf("range %v after %d: %d bytes (n %d), %v", rg, first, len(got), n, err)
			}
		}
	}

	// A failing writer: WriteTo returns its error and the bytes it took.
	rd := open(0, int64(len(data)))
	w := &errWriter{limit: 2*bs + 10}
	n, err := rd.(io.WriterTo).WriteTo(w)
	rd.Close()
	if !errors.Is(err, errWriteFailed) || n != int64(w.limit) || !bytes.Equal(w.buf.Bytes(), data[:w.limit]) {
		t.Fatalf("failing writer: n %d, %v", n, err)
	}

	// Block 6 loses three shards (more than m): the blocks before it are
	// written, then too few shards.
	for _, i := range []int{0, 2, 4} {
		files[i][l.ShardOffset(6)+hs] ^= 0x01
	}
	rd = open(0, int64(len(data)))
	var b bytes.Buffer
	n, err = io.Copy(&b, rd)
	rd.Close()
	if !errors.Is(err, ErrTooFewShards) || n != 6*bs || !bytes.Equal(b.Bytes(), data[:6*bs]) {
		t.Fatalf("too few shards: n %d, %v", n, err)
	}
}
