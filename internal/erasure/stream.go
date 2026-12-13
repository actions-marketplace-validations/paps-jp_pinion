// SPDX-License-Identifier: MIT OR Apache-2.0

package erasure

import (
	"crypto/md5"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// Shard file format (bitrot protected):
//
//	repeat for every block: hash(shard block) || shard block
//
// The hash is the CRC-32C (4 bytes) or, in older files, the SHA-256 (32
// bytes) of the shard block; the object metadata records which (Hash).
// Data is cut into blocks of BlockSize bytes (the last block may be
// shorter); every block is split into k shards of ceil(len/k) bytes and
// encoded into m parity shards. Shard i of every block is appended to shard
// file i, preceded by its hash, so a reader can verify exactly the blocks it
// reads.

// BlockSize is the default erasure block size.
const BlockSize = 1 << 20

// ErrBitrot reports a shard block whose hash does not match.
var ErrBitrot = errors.New("erasure: shard block hash mismatch (bitrot)")

// Layout describes how Size bytes of data are laid out in shard files.
type Layout struct {
	Size      int64
	K         int
	BlockSize int64
	Hash      Hash
}

// Blocks returns the number of blocks.
func (l Layout) Blocks() int64 {
	if l.Size <= 0 {
		return 0
	}
	return (l.Size + l.BlockSize - 1) / l.BlockSize
}

// BlockLen returns the data length of block b.
func (l Layout) BlockLen(b int64) int64 {
	if b == l.Blocks()-1 {
		return l.Size - b*l.BlockSize
	}
	return l.BlockSize
}

// ShardLen returns the shard length of block b.
func (l Layout) ShardLen(b int64) int64 {
	return (l.BlockLen(b) + int64(l.K) - 1) / int64(l.K)
}

// ShardOffset returns the offset of block b in a shard file.
func (l Layout) ShardOffset(b int64) int64 {
	full := (l.BlockSize + int64(l.K) - 1) / int64(l.K)
	return b * (int64(l.Hash.Size()) + full)
}

// ShardFileSize returns the size of each shard file.
func (l Layout) ShardFileSize() int64 {
	n := l.Blocks()
	if n == 0 {
		return 0
	}
	return l.ShardOffset(n-1) + int64(l.Hash.Size()) + l.ShardLen(n-1)
}

// EncodeResult is returned by EncodeStream.
type EncodeResult struct {
	Size int64
	MD5  []byte
	// Errs holds the first write error of each shard writer (nil = ok).
	Errs []error
}

// Healthy returns the number of writers without an error.
func (r EncodeResult) Healthy() int {
	n := 0
	for _, e := range r.Errs {
		if e == nil {
			n++
		}
	}
	return n
}

// errNoWriter marks a shard without a writer.
var errNoWriter = errors.New("erasure: shard has no writer")

// encodeDepth is the number of blocks in flight in EncodeStream: one being
// read and encoded while the writers hash and write the others.
const encodeDepth = 3

// encodeJob is one encoded block: the shards with room for their hash in
// front, so each writer sends header and shard in one Write.
type encodeJob struct {
	data    []byte   // the block as read
	frames  [][]byte // per shard: hash || shard
	shards  [][]byte // per shard: the shard part of frames[i]
	backing []byte
	pending sync.WaitGroup // writers that still use the job
}

// jobPools keeps encodeJob buffers per (block size, shard count, shard size).
var jobPools sync.Map // [3]int -> *sync.Pool

func (c *Coder) getJob(blockSize int) *encodeJob {
	n := c.k + c.m
	shardMax := c.ShardSize(blockSize)
	key := [3]int{blockSize, n, shardMax}
	p, ok := jobPools.Load(key)
	if !ok {
		p, _ = jobPools.LoadOrStore(key, &sync.Pool{New: func() any {
			return &encodeJob{
				data:    make([]byte, blockSize),
				backing: make([]byte, (MaxHashSize+shardMax)*n),
				frames:  make([][]byte, n),
				shards:  make([][]byte, n),
			}
		}})
	}
	return p.(*sync.Pool).Get().(*encodeJob)
}

func (c *Coder) putJob(blockSize int, j *encodeJob) {
	key := [3]int{blockSize, c.k + c.m, c.ShardSize(blockSize)}
	if p, ok := jobPools.Load(key); ok {
		p.(*sync.Pool).Put(j)
	}
}

// layout points the shards of j at its backing for a block of got bytes,
// with hs bytes for the hash in front of each, and copies the data shards
// in (zero padded).
func (j *encodeJob) layout(c *Coder, got, hs int) {
	size := c.ShardSize(got)
	frame := hs + size
	for i := range j.frames {
		j.frames[i] = j.backing[i*frame : (i+1)*frame : (i+1)*frame]
		j.shards[i] = j.frames[i][hs:]
	}
	// Parity shards and hashes are overwritten; only the padding of the
	// data shards past the end of the block needs zeroing.
	for i := 0; i < c.k; i++ {
		lo := i * size
		copied := 0
		if lo < got {
			copied = copy(j.shards[i], j.data[lo:got])
		}
		clear(j.shards[i][copied:])
	}
}

// EncodeStream reads r to EOF and appends shard i of every block, preceded
// by its hash h, to ws[i].
// A nil writer counts as failed; a writer that fails is not used again.
// Reading errors abort the encoding and are returned as is; write errors are
// reported in the result. When fewer than minHealthy writers remain usable,
// encoding stops with ErrTooFewShards.
//
// Every writer has its own goroutine, which hashes its shard and writes it,
// so the drives are written in parallel; the next block is read, hashed
// (MD5) and encoded meanwhile. EncodeStream returns only after every writer
// goroutine has finished.
func (c *Coder) EncodeStream(r io.Reader, ws []io.Writer, blockSize int, minHealthy int, h Hash) (EncodeResult, error) {
	n := c.k + c.m
	hs := h.Size()
	if len(ws) != n {
		return EncodeResult{}, fmt.Errorf("erasure: got %d writers, want %d", len(ws), n)
	}
	res := EncodeResult{Errs: make([]error, n)}
	for i, w := range ws {
		if w == nil {
			res.Errs[i] = errNoWriter
		}
	}
	if res.Healthy() < minHealthy {
		return res, ErrTooFewShards
	}

	// Writer goroutines. res.Errs[i] is written by writer i only and read
	// after wg.Wait; failed counts the writers that failed so far. A writer
	// that failed keeps taking jobs (without writing) so none waits on it.
	var (
		wg     sync.WaitGroup
		failed atomic.Int32
		chans  = make([]chan *encodeJob, n)
	)
	for i, w := range ws {
		if res.Errs[i] != nil {
			continue
		}
		chans[i] = make(chan *encodeJob, encodeDepth)
		wg.Add(1)
		go func(i int, w io.Writer, jobs <-chan *encodeJob) {
			defer wg.Done()
			for j := range jobs {
				if res.Errs[i] == nil {
					f := j.frames[i]
					h.put(f[:hs], f[hs:])
					if _, err := w.Write(f); err != nil {
						res.Errs[i] = err
						failed.Add(1)
					}
				}
				j.pending.Done()
			}
		}(i, w, chans[i])
	}
	initialFailed := n - res.Healthy()
	healthy := func() int { return n - initialFailed - int(failed.Load()) }

	// Jobs return to the free list once every writer is done with them.
	// They are taken from the pool on demand, so a one-block object uses
	// one.
	free := make(chan *encodeJob, encodeDepth)
	allocated := 0
	inFlight := make(chan *encodeJob, encodeDepth)
	recycle := func(j *encodeJob) {
		j.pending.Wait()
		free <- j
	}
	finish := func() {
		for _, ch := range chans {
			if ch != nil {
				close(ch)
			}
		}
		wg.Wait()
		close(inFlight)
		for j := range inFlight {
			j.pending.Wait()
			c.putJob(blockSize, j)
		}
		close(free)
		for j := range free {
			c.putJob(blockSize, j)
		}
	}

	sum := md5.New()
	var err error
	for {
		var j *encodeJob
		select {
		case j = <-free:
		default:
			if allocated < encodeDepth {
				j = c.getJob(blockSize)
				allocated++
			} else {
				// Every buffer is in flight: wait for the oldest block.
				recycle(<-inFlight)
				j = <-free
			}
		}
		var got int
		got, err = io.ReadFull(r, j.data)
		if got > 0 {
			data := j.data[:got]
			res.Size += int64(got)
			md5Done := make(chan struct{})
			go func() {
				sum.Write(data)
				close(md5Done)
			}()
			j.layout(c, got, hs)
			e := c.Encode(j.shards)
			<-md5Done
			if e != nil {
				free <- j
				finish()
				return res, e
			}
			j.pending.Add(n - initialFailed)
			for _, ch := range chans {
				if ch != nil {
					ch <- j
				}
			}
			inFlight <- j
		} else {
			free <- j
		}
		if healthy() < minHealthy {
			finish()
			return res, ErrTooFewShards
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			finish()
			return res, err
		}
	}
	finish()
	if res.Healthy() < minHealthy {
		return res, ErrTooFewShards
	}
	res.MD5 = sum.Sum(nil)
	return res, nil
}

// ShardOpener opens shard i for reading n bytes starting at off.
type ShardOpener func(shard int, off, n int64) (io.ReadCloser, error)

// ReadOptions configures NewReader.
type ReadOptions struct {
	Layout Layout
	// Offset and Length select the data range.
	Offset, Length int64
	Open           ShardOpener
	// OnBad is called (once per shard) when a shard cannot be opened, is
	// short, or fails its hash check. It may be nil.
	OnBad func(shard int, err error)
	// Skip marks shards that are known to be unavailable.
	Skip []bool
}

// NewReader returns a reader for a data range decoded from shard files. It
// reads from data shards first and switches to parity shards (decoding the
// missing data) when a shard fails.
//
// The shards of a block are read and verified in parallel, and the next
// block is decoded in the background while the current one is consumed.
func (c *Coder) NewReader(o ReadOptions) (io.ReadCloser, error) {
	l := o.Layout
	if o.Offset < 0 || o.Length < 0 || o.Offset+o.Length > l.Size {
		return nil, fmt.Errorf("erasure: invalid range %d+%d for size %d", o.Offset, o.Length, l.Size)
	}
	n := c.k + c.m
	r := &reader{c: c, o: o, streams: make([]io.ReadCloser, n), bad: make([]bool, n), shards: make([][]byte, n)}
	for i := range r.bad {
		if i < len(o.Skip) && o.Skip[i] {
			r.bad[i] = true
		}
	}
	if o.Length > 0 {
		r.block = o.Offset / l.BlockSize
		r.last = (o.Offset + o.Length - 1) / l.BlockSize
		r.skip = o.Offset - r.block*l.BlockSize
		r.remaining = o.Length
		hs := int64(l.Hash.Size())
		frame := hs + l.ShardLen(r.block)
		if r.last > r.block {
			frame = max(frame, hs+l.ShardLen(r.block+1))
		}
		r.sets[0] = getReadSet(n, int(frame))
		if r.last > r.block {
			r.sets[1] = getReadSet(n, int(frame))
		}
	}
	return r, nil
}

// readSet holds the buffers of one block: per shard hash || shard, and the
// data shards rebuilt from parity.
type readSet struct {
	frame  int
	frames [][]byte
	spare  [][]byte
}

// readPools keeps readSets per (shard count, frame size class).
var readPools sync.Map // [2]int -> *sync.Pool

func readPoolKey(n, frame int) [2]int {
	class := 4 << 10
	for class < frame {
		class <<= 1
	}
	return [2]int{n, class}
}

func getReadSet(n, frame int) *readSet {
	key := readPoolKey(n, frame)
	p, ok := readPools.Load(key)
	if !ok {
		p, _ = readPools.LoadOrStore(key, &sync.Pool{New: func() any {
			return &readSet{frame: key[1], frames: make([][]byte, n), spare: make([][]byte, n)}
		}})
	}
	return p.(*sync.Pool).Get().(*readSet)
}

func putReadSet(s *readSet) {
	if s == nil {
		return
	}
	if p, ok := readPools.Load([2]int{len(s.frames), s.frame}); ok {
		p.(*sync.Pool).Put(s)
	}
}

// frameBuf returns shard i's buffer of the set, allocated on first use.
func (s *readSet) frameBuf(i int) []byte {
	if s.frames[i] == nil {
		s.frames[i] = make([]byte, s.frame)
	}
	return s.frames[i]
}

type reader struct {
	c         *Coder
	o         ReadOptions
	streams   []io.ReadCloser
	bad       []bool
	shards    [][]byte
	block     int64 // next block to decode
	last      int64
	skip      int64 // bytes to skip in the next decoded block
	remaining int64
	segs      [][]byte // decoded, not yet returned
	err       error
	sets      [2]*readSet
	next      chan decodedBlock // background decode of r.block, or nil
	nextSet   int               // the set that decode fills
}

// decodedBlock is the result of decoding one block.
type decodedBlock struct {
	data [][]byte // the k data shards
	blen int64
	bad  []badShard // shards that failed (OnBad is called by Read)
	err  error
}

type badShard struct {
	shard int
	err   error
}

func (r *reader) Read(p []byte) (int, error) {
	for len(r.segs) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.remaining <= 0 {
			return 0, io.EOF
		}
		if err := r.nextBlock(); err != nil {
			r.err = err
			return 0, err
		}
	}
	n := 0
	for n < len(p) && len(r.segs) > 0 {
		c := copy(p[n:], r.segs[0])
		n += c
		if c == len(r.segs[0]) {
			r.segs = r.segs[1:]
		} else {
			r.segs[0] = r.segs[0][c:]
		}
	}
	return n, nil
}

// WriteTo writes the rest of the range to w straight from the decoded
// blocks. io.Copy uses it, which saves the copy into its buffer that Read
// makes: on a GET that copy of every byte was most of the memory traffic.
func (r *reader) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for {
		for len(r.segs) > 0 {
			seg := r.segs[0]
			n, err := w.Write(seg)
			total += int64(n)
			if n == len(seg) {
				r.segs = r.segs[1:]
			} else {
				r.segs[0] = seg[n:]
				if err == nil {
					err = io.ErrShortWrite
				}
			}
			if err != nil {
				return total, err
			}
		}
		if r.err != nil {
			return total, r.err
		}
		if r.remaining <= 0 {
			return total, nil
		}
		if err := r.nextBlock(); err != nil {
			r.err = err
			return total, err
		}
	}
}

// nextBlock makes the next block current: it takes the background result
// (or decodes now) and starts decoding the block after it into the other
// buffer set.
func (r *reader) nextBlock() error {
	var d decodedBlock
	set := 0
	if r.next != nil {
		d, set = <-r.next, r.nextSet
		r.next = nil
	} else {
		d = r.decode(r.block, r.sets[0])
	}
	for _, b := range d.bad {
		if r.o.OnBad != nil {
			r.o.OnBad(b.shard, b.err)
		}
	}
	if d.err != nil {
		return d.err
	}
	// Cut [skip, skip+remaining) out of the concatenated data shards.
	start, end := r.skip, min(d.blen, r.skip+r.remaining)
	r.segs = r.segs[:0]
	pos := int64(0)
	for _, s := range d.data {
		lo, hi := pos, pos+int64(len(s))
		pos = hi
		if hi <= start || lo >= end {
			continue
		}
		r.segs = append(r.segs, s[max(start, lo)-lo:min(end, hi)-lo])
	}
	r.remaining -= end - start
	r.skip = 0
	r.block++
	if r.remaining > 0 && r.block <= r.last && r.sets[1] != nil {
		// segs point into sets[set]; decode the next block into the other.
		r.nextSet = 1 - set
		ch := make(chan decodedBlock, 1)
		r.next = ch
		b, into := r.block, r.sets[r.nextSet]
		go func() { ch <- r.decode(b, into) }()
	}
	return nil
}

// decode reads, verifies and (if needed) reconstructs block b into set. It
// reads the first k usable shards in parallel and falls back to the next
// shards for those that fail. Only one decode runs at a time; it owns
// r.streams, r.bad and r.shards meanwhile.
func (r *reader) decode(b int64, set *readSet) decodedBlock {
	l := r.o.Layout
	k, n := r.c.k, r.c.k+r.c.m
	slen := l.ShardLen(b)
	hs := int64(l.Hash.Size())
	var d decodedBlock
	for i := range r.shards {
		r.shards[i] = nil
	}
	errs := make([]error, n)
	have, next := 0, 0
	for have < k {
		// Pick the next candidates, in shard order.
		var batch []int
		for ; next < n && have+len(batch) < k; next++ {
			if !r.bad[next] {
				batch = append(batch, next)
			}
		}
		if len(batch) == 0 {
			break
		}
		var wg sync.WaitGroup
		for _, i := range batch {
			buf := set.frameBuf(i)[:hs+slen]
			errs[i] = nil
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = r.readShard(i, b, buf)
			}()
		}
		wg.Wait()
		for _, i := range batch {
			if err := errs[i]; err != nil {
				if r.streams[i] != nil {
					r.streams[i].Close()
					r.streams[i] = nil
				}
				r.bad[i] = true
				d.bad = append(d.bad, badShard{i, err})
				continue
			}
			r.shards[i] = set.frames[i][hs : hs+slen]
			have++
		}
	}
	if have < k {
		d.err = ErrTooFewShards
		return d
	}
	if err := r.c.reconstruct(r.shards, false, set.spare); err != nil {
		d.err = err
		return d
	}
	d.data = r.shards[:k]
	d.blen = l.BlockLen(b)
	return d
}

// readShard reads shard i of block b into buf (hash || shard) and verifies
// it, opening the shard stream on first use.
func (r *reader) readShard(i int, b int64, buf []byte) error {
	l := r.o.Layout
	hs := l.Hash.Size()
	if r.streams[i] == nil {
		off := l.ShardOffset(b)
		end := l.ShardOffset(r.last) + int64(hs) + l.ShardLen(r.last)
		s, err := r.o.Open(i, off, end-off)
		if err != nil {
			return err
		}
		r.streams[i] = s
	}
	if _, err := io.ReadFull(r.streams[i], buf); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	if !l.Hash.ok(buf[:hs], buf[hs:]) {
		return ErrBitrot
	}
	return nil
}

func (r *reader) Close() error {
	if r.next != nil {
		<-r.next
		r.next = nil
	}
	for i, s := range r.streams {
		if s != nil {
			s.Close()
			r.streams[i] = nil
		}
	}
	r.segs = nil
	for i, s := range r.sets {
		putReadSet(s)
		r.sets[i] = nil
	}
	return nil
}

// VerifyShard reads a whole shard file and checks every block hash. It
// returns ErrBitrot (wrapped with the block number) on the first mismatch.
func VerifyShard(rd io.Reader, l Layout) error {
	hs := int64(l.Hash.Size())
	for b := int64(0); b < l.Blocks(); b++ {
		buf := make([]byte, hs+l.ShardLen(b))
		if _, err := io.ReadFull(rd, buf); err != nil {
			return fmt.Errorf("block %d: %w", b, err)
		}
		if !l.Hash.ok(buf[:hs], buf[hs:]) {
			return fmt.Errorf("block %d: %w", b, ErrBitrot)
		}
	}
	return nil
}

// RebuildOptions configures RebuildShards.
type RebuildOptions struct {
	Layout Layout
	Open   ShardOpener
	// Targets receives the rebuilt shard files, by shard index.
	Targets map[int]io.Writer
	// Skip marks shards that must not be read (the ones being rebuilt are
	// skipped automatically).
	Skip []bool
	// OnBad is called when a source shard fails; it may be nil.
	OnBad func(shard int, err error)
}

// RebuildShards regenerates whole shard files from the remaining shards,
// block by block, verifying every source block.
func (c *Coder) RebuildShards(o RebuildOptions) error {
	n := c.k + c.m
	l := o.Layout
	skip := make([]bool, n)
	for i := range skip {
		_, target := o.Targets[i]
		skip[i] = target || i < len(o.Skip) && o.Skip[i]
	}
	streams := make([]io.ReadCloser, n)
	defer func() {
		for _, s := range streams {
			if s != nil {
				s.Close()
			}
		}
	}()
	bad := func(i int, err error) {
		if streams[i] != nil {
			streams[i].Close()
			streams[i] = nil
		}
		if !skip[i] {
			skip[i] = true
			if o.OnBad != nil {
				o.OnBad(i, err)
			}
		}
	}
	shards := make([][]byte, n)
	hs := int64(l.Hash.Size())
	hdr := make([]byte, hs)
	for b := int64(0); b < l.Blocks(); b++ {
		slen := l.ShardLen(b)
		for i := range shards {
			shards[i] = nil
		}
		have := 0
		for i := 0; i < n && have < c.k; i++ {
			if skip[i] {
				continue
			}
			if streams[i] == nil {
				off := l.ShardOffset(b)
				s, err := o.Open(i, off, l.ShardFileSize()-off)
				if err != nil {
					bad(i, err)
					continue
				}
				streams[i] = s
			}
			buf := make([]byte, hs+slen)
			if _, err := io.ReadFull(streams[i], buf); err != nil {
				bad(i, err)
				continue
			}
			if !l.Hash.ok(buf[:hs], buf[hs:]) {
				bad(i, ErrBitrot)
				continue
			}
			shards[i] = buf[hs:]
			have++
		}
		if have < c.k {
			return ErrTooFewShards
		}
		if err := c.Reconstruct(shards); err != nil {
			return err
		}
		for i, w := range o.Targets {
			l.Hash.put(hdr, shards[i])
			if _, err := w.Write(hdr); err != nil {
				return err
			}
			if _, err := w.Write(shards[i]); err != nil {
				return err
			}
		}
	}
	return nil
}
