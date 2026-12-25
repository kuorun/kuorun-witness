package counter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kuo.run/witness/internal/testkit"
)

// places are the two kinds of place, each with an empty number.
func places(t *testing.T) map[string]Place {
	return map[string]Place{
		"bucket": Bucket(testkit.NewS3().Client, "example-bucket", "witnesses/atlas"),
		"folder": testkit.Must(Open(t.TempDir(), "atlas")),
	}
}

func TestCounter(t *testing.T) {
	ctx := context.Background()
	for name, place := range places(t) {
		t.Run(name, func(t *testing.T) {
			guard := filepath.Join(t.TempDir(), "counter")
			at := func(want uint64) {
				t.Helper()
				if n, err := New(place, guard).Check(ctx); err != nil || n != want {
					t.Fatal("at", n, "want", want, err)
				}
			}
			at(0)
			c := New(place, guard)
			if err := c.Start(ctx); err != nil {
				t.Fatal(err)
			}
			at(1)
			old := testkit.Must(os.ReadFile(guard))
			for range 3 {
				if err := c.Advance(ctx); err != nil {
					t.Fatal(err)
				}
			}
			at(4)
			// Each start moves it too.
			if err := New(place, guard).Start(ctx); err != nil {
				t.Fatal(err)
			}
			at(5)
			// The process of before notices.
			if err := c.Advance(ctx); !errors.Is(err, ErrBehind) {
				t.Fatal(err)
			}

			// An earlier guard, and one without its counter.
			last := testkit.Must(os.ReadFile(guard))
			for _, data := range [][]byte{old, nil} {
				os.Remove(guard)
				if data != nil {
					if err := os.WriteFile(guard, data, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := New(place, guard).Start(ctx); !errors.Is(err, ErrBehind) || !strings.Contains(err.Error(), "it is at ") {
					t.Fatal(err)
				}
				if err := New(place, guard).Renew(ctx); !errors.Is(err, ErrBehind) {
					t.Fatal(err)
				}
				if now, _ := os.ReadFile(guard); string(now) != string(data) {
					t.Fatal("changed the guard")
				}
			}
			for _, damaged := range []string{"", "\n", "1 x\n2 y\n", string(last[:len(last)-1])} {
				if err := os.WriteFile(guard, []byte(damaged), 0600); err != nil {
					t.Fatal(err)
				}
				if err := New(place, guard).Start(ctx); err == nil {
					t.Fatalf("accepted %q", damaged)
				}
			}
		})
	}
}

// The process can stop, or the answer get lost, at any step.
func TestInterruptedAdvance(t *testing.T) {
	ctx, remote := context.Background(), testkit.NewS3()
	place, guard := Bucket(remote.Client, "example-bucket", "atlas"), filepath.Join(t.TempDir(), "counter")
	restart := func() *Counter {
		t.Helper()
		c := New(place, guard)
		if err := c.Start(ctx); err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Before the first number went out.
	remote.Down.Store(true)
	if New(place, guard).Start(ctx) == nil {
		t.Fatal("started without an answer")
	}
	remote.Down.Store(false)
	remote.ReadOnly.Store(true)
	if err := New(place, guard).Start(ctx); err == nil || !strings.Contains(err.Error(), "cannot be written") {
		t.Fatal(err)
	}
	remote.ReadOnly.Store(false)
	c := restart()

	// Written in the guard and not outside. The same number goes out later, and
	// then another one that the copies made meanwhile do not have.
	remote.ReadOnly.Store(true)
	for range 2 {
		if err := c.Advance(ctx); err == nil || errors.Is(err, ErrBehind) {
			t.Fatal(err)
		}
	}
	proposed := c.proposed
	restarted := New(place, guard)
	if err := restarted.Start(ctx); err == nil || restarted.proposed != proposed {
		t.Fatal(err)
	}
	remote.ReadOnly.Store(false)
	if err := c.Advance(ctx); err != nil || c.accepted.n != proposed.n+1 {
		t.Fatal(err)
	}

	// Written outside, and its answer was lost.
	remote.Deaf.Store(true)
	before := c.accepted.n
	if err := c.Advance(ctx); err != nil || c.accepted.n != before+1 {
		t.Fatal(err)
	}
	remote.Deaf.Store(false)
	if err := c.Advance(ctx); err != nil {
		t.Fatal(err)
	}
	restart()
}

func TestRenew(t *testing.T) {
	ctx, remote := context.Background(), testkit.NewS3()
	place, guard := Bucket(remote.Client, "example-bucket", "atlas"), filepath.Join(t.TempDir(), "counter")
	c := New(place, guard)
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	early := remote.Objects()
	for range 3 {
		if err := c.Advance(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := New(place, guard).Renew(ctx); err == nil || !strings.Contains(err.Error(), "nothing to renew") {
		t.Fatal(err)
	}
	// The bucket was emptied, and then it went back.
	for _, objects := range []map[string][]byte{{}, early} {
		remote.Set(objects)
		if New(place, guard).Start(ctx) == nil {
			t.Fatal("started with another number outside")
		}
		if err := New(place, guard).Renew(ctx); err != nil {
			t.Fatal(err)
		}
		if err := New(place, guard).Start(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAddresses(t *testing.T) {
	for _, bad := range []string{
		"", "relative/path", "https://example.org/x", "s3://bucket", "s3://bucket/path", "s3://bucket/path?region=x",
		"s3://bucket/../path?region=eu-central-1", "s3://user@bucket/path?region=eu-central-1",
		"s3://bucket/path?region=eu-central-1&other=1", "s3://BUCKET/path?region=eu-central-1",
	} {
		if _, err := Open(bad, "atlas"); err == nil {
			t.Error("accepted", bad)
		}
	}
	for address, key := range map[string]string{
		"s3://bucket?region=eu-central-1":            "atlas",
		"s3://bucket/?region=eu-central-1":           "atlas",
		"s3://my-bucket/a/b/?region=eu-south-2":      "a/b/atlas",
		"s3://my-bucket/witnesses?region=eu-south-2": "witnesses/atlas",
	} {
		if place, err := Open(address, "atlas"); err != nil || place.(object).key != key {
			t.Error(address, err)
		}
	}
	// A directory that is not mounted says nothing about the number.
	missing := testkit.Must(Open("/nonexistent/elsewhere", "atlas"))
	if _, _, err := missing.Read(context.Background()); err == nil {
		t.Error("read a missing directory")
	}
}
