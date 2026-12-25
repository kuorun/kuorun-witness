package journal

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"kuo.run/witness/internal/durable"
)

const dayLayout = "2006-01-02"

var dayName = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// days is a directory with one file of JSON lines for each day, in UTC. Lines
// are only added to the last one. A whole day can be removed.
type days struct {
	dir   string
	name  string // Day of the open file.
	file  *os.File
	end   int64 // Bytes that are durable.
	dirty bool  // An earlier write failed and may have left something.
}

// append returns when the lines are on the disk. After an error nothing of them
// counts, and the next call writes over what they left.
func (d *days) append(now time.Time, lines []byte) error {
	if d.dirty {
		if err := d.file.Truncate(d.end); err != nil {
			return err
		}
		d.dirty = false
	}
	// A clock that goes back does not go back to an earlier file.
	if day := now.UTC().Format(dayLayout); day > d.name {
		if err := d.open(day); err != nil {
			return err
		}
	}
	d.dirty = true
	if _, err := d.file.WriteAt(lines, d.end); err != nil {
		return err
	}
	if err := d.file.Sync(); err != nil {
		return err
	}
	d.end += int64(len(lines))
	d.dirty = false
	return nil
}

// open changes to the file of a day.
func (d *days) open(day string) error {
	f, err := os.OpenFile(filepath.Join(d.dir, day), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err == nil {
		err = durable.SyncDir(d.dir)
	}
	if err != nil {
		f.Close()
		return err
	}
	d.close()
	d.name, d.file, d.end, d.dirty = day, f, info.Size(), false
	return nil
}

func (d *days) close() {
	if d.file != nil {
		d.file.Close()
	}
}

// list returns the days that there are, in order.
func (d *days) list() ([]string, error) {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if dayName.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

// mark is a place in the files.
type mark struct {
	Day string
	End int64
}

// at is where the next line goes.
func (d *days) at() mark { return mark{d.name, d.end} }

// resume opens the last day and gives the lines that follow a mark. In the last
// file, a line that is not accepted is what remains of a write that never
// ended: it moves to another file with everything after it. Nothing is deleted.
func (d *days) resume(from mark, accept func(line []byte) bool) (left bool, err error) {
	names, err := d.list()
	if err != nil || len(names) == 0 {
		return false, err
	}
	good := int64(0)
	for _, name := range names {
		if name < from.Day {
			continue
		}
		good = 0
		if name == from.Day {
			good = from.End
		}
		whole := true
		err := eachLine(filepath.Join(d.dir, name), good, func(line []byte) error {
			if whole = accept(line); !whole {
				return errStop
			}
			good += int64(len(line)) + 1
			return nil
		})
		if err != nil {
			return false, err
		}
		if !whole && name != names[len(names)-1] {
			return false, fmt.Errorf("%s is damaged", filepath.Join(d.dir, name))
		}
	}
	if err := d.open(names[len(names)-1]); err != nil {
		return false, err
	}
	if d.name < from.Day {
		good = d.end
	}
	if good > d.end {
		return false, fmt.Errorf("%s has lost its last lines", filepath.Join(d.dir, d.name))
	}
	if good == d.end {
		return false, nil
	}
	rest := make([]byte, d.end-good)
	if _, err := d.file.ReadAt(rest, good); err != nil {
		return false, err
	}
	if err := durable.Write(filepath.Join(d.dir, "unfinished-"+time.Now().UTC().Format("20060102T150405.000Z")), rest); err != nil {
		return false, err
	}
	if err := d.file.Truncate(good); err != nil {
		return false, err
	}
	d.end = good
	return true, d.file.Sync()
}

// last returns the last day that there is, or nothing.
func (d *days) last() (string, error) {
	names, err := d.list()
	if err != nil || len(names) == 0 {
		return "", err
	}
	return names[len(names)-1], nil
}

var errStop = errors.New("stop")

// eachLine reads a file from an offset until the function returns errStop. A last line without
// its end was never complete, and does not count.
func eachLine(path string, from int64, do func(line []byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if err := do(bytes.TrimSuffix(line, []byte("\n"))); err == errStop {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// each reads the lines from the day that has a number, or from the first day
// that is left. The number of a line grows with each line.
func (d *days) each(from uint64, number func(line []byte) (uint64, bool), do func(line []byte) error) error {
	names, err := d.list()
	if err != nil {
		return err
	}
	for len(names) > 1 {
		// The second day is enough when it begins before the number.
		enough := false
		if err := eachLine(filepath.Join(d.dir, names[1]), 0, func(line []byte) error {
			n, ok := number(line)
			enough = ok && n <= from
			return errStop
		}); err != nil {
			return err
		}
		if !enough {
			break
		}
		names = names[1:]
	}
	for _, name := range names {
		stopped := false
		if err := eachLine(filepath.Join(d.dir, name), 0, func(line []byte) error {
			err := do(line)
			stopped = err == errStop
			return err
		}); err != nil || stopped {
			return err
		}
	}
	return nil
}
