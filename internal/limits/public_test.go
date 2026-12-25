package limits

import (
	"testing"
	"time"
)

func TestPublicAllowance(t *testing.T) {
	now := time.Now()
	spend := func(p *Public, d *Daily, refresh bool, at time.Time) bool {
		if !p.Admits(at, refresh, d) {
			return false
		}
		p.Count(at, refresh, d)
		return true
	}
	p, err := newPublic("10", false)
	if err != nil {
		t.Fatal(err)
	}
	// Refreshes never leave a growing log without room.
	refreshes, growth := 0, 0
	for range 20 {
		if spend(p, NewDaily(1000), true, now) {
			refreshes++
		}
	}
	for range 20 {
		if spend(p, NewDaily(1000), false, now) {
			growth++
		}
	}
	if refreshes != 5 || growth != 5 {
		t.Fatal("shares", refreshes, growth)
	}
	if !spend(p, NewDaily(1000), false, now.Add(time.Minute)) {
		t.Fatal("the minute did not pass")
	}

	p, _ = newPublic("", false)
	d := NewDaily(24)
	atOnce := func(n int) {
		t.Helper()
		for i := range n {
			if !spend(p, d, false, now) || !spend(p, d, true, now) {
				t.Fatal("submissions at once", i)
			}
		}
		if spend(p, d, false, now) || spend(p, d, true, now) {
			t.Fatal("daily allowance exceeded")
		}
	}
	atOnce(firstSubmissions)
	now = now.Add(48 * time.Hour)
	atOnce(24)
	later := now.Add(time.Hour + time.Second)
	if !spend(p, d, false, later) || spend(p, d, false, later) {
		t.Fatal("one twenty-fourth in an hour")
	}
	// A clock that moves back earns nothing.
	if spend(p, d, false, now) || spend(p, d, false, later) {
		t.Fatal("allowance earned twice")
	}
	// Nobody gains anything by raising and lowering the allowance.
	d = NewDaily(1200)
	p.Resize(d, 5)
	p.Resize(d, 1200)
	atOnce(5)
	for _, bad := range []string{"1", "0", "-1", "a", "100001"} {
		if _, err := newPublic(bad, false); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	var none *Public
	if !none.Admits(now, false, nil) {
		t.Fatal("no limit configured")
	}
	none.Count(now, false, nil)
}

// One log cannot use up the minute of the others, and all those of a list leave
// room for an open main log.
func TestSharesOfTheMinute(t *testing.T) {
	now := time.Now()
	p, err := newPublic("80", true)
	if err != nil {
		t.Fatal(err)
	}
	take := func(d *Daily, at time.Time) (n int) {
		for p.Admits(at, false, d) {
			p.Count(at, false, d)
			n++
		}
		return n
	}
	one := NewDaily(100000)
	if n := take(one, now); n != 20 {
		t.Fatal("one log at once", n)
	}
	if n := take(one, now.Add(15*time.Second)); n != 5 {
		t.Fatal("the same log after a quarter of a minute", n)
	}
	others := 0
	for range 5 {
		others += take(NewDaily(100000), now.Add(15*time.Second))
	}
	if others != 35 {
		t.Fatal("logs of a list", others)
	}
	if n := take(nil, now.Add(15*time.Second)); n != 20 {
		t.Fatal("open main log", n)
	}
	// Without an open main log the list has the whole minute.
	if p, err = newPublic("80", false); err != nil {
		t.Fatal(err)
	}
	others = 0
	for range 5 {
		others += take(NewDaily(100000), now)
	}
	if others != 80 {
		t.Fatal("list alone", others)
	}
}
