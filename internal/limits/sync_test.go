package limits

import (
	"os"
	"path/filepath"
	"testing"

	"kuo.run/witness/internal/testkit"
)

func TestSync(t *testing.T) {
	d, dir := testkit.Config().Deployment, t.TempDir()
	one := Allocation{ID: firstClient, RPM: 20}
	two := Allocation{ID: secondClient, RPM: 30}
	entries := func() int { return len(testkit.Must(os.ReadDir(dir))) }
	apply := func(export []byte, want bool) {
		t.Helper()
		changed, err := Sync(d, export, dir)
		if err != nil || changed != want {
			t.Fatal(changed, err)
		}
	}
	apply(reservations(t, nil, one), true)
	token := read(t, dir, current, firstClient)
	apply(reservations(t, nil, one), false)

	// What an attempt without power left behind does not count.
	next := reservations(t, nil, one, two)
	partial := filepath.Join(dir, "0123456789abcdef")
	if err := os.Mkdir(partial, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("0123456789abcdef", filepath.Join(dir, ".pending")); err != nil {
		t.Fatal(err)
	}
	apply(next, true)
	if read(t, dir, current, firstClient) != token {
		t.Fatal("the client lost its token")
	}
	if n := entries(); n != 3 {
		t.Fatal("old limits remain", n)
	}
	apply(reservations(t, nil), true)
	apply(next, true)
	if n := entries(); n != 3 {
		t.Fatal("old limits remain", n)
	}

	// A refused export leaves the limits in force as they were.
	inForce := testkit.Must(os.Readlink(filepath.Join(dir, current)))
	for name, export := range map[string][]byte{
		"text":     []byte("<html>"),
		"path":     reservations(t, func(r *Reservations) { r.Policy.Checksum = "../../../../etc/kuorun" }, one),
		"checksum": reservations(t, func(r *Reservations) { r.Allocations[0].RPM++ }, one),
	} {
		if _, err := Sync(d, export, dir); err == nil {
			t.Error("accepted", name)
		}
	}
	if now := testkit.Must(os.Readlink(filepath.Join(dir, current))); now != inForce {
		t.Fatal("a refused export changed the limits")
	}
	// Limits that the operator applied by hand keep their tokens and stay.
	manual := t.TempDir()
	testkit.Must(Allocate(d, reservations(t, nil, one), filepath.Join(manual, "first"), ""))
	if err := os.Symlink("first", filepath.Join(manual, current)); err != nil {
		t.Fatal(err)
	}
	token = read(t, manual, current, firstClient)
	if _, err := Sync(d, next, manual); err != nil || read(t, manual, current, firstClient) != token || read(t, manual, "first", firstClient) != token {
		t.Fatal("limits applied by hand", err)
	}
	// A link that leaves the directory belongs to somebody else.
	other := t.TempDir()
	if err := os.Symlink("/etc", filepath.Join(other, current)); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(d, next, other); err == nil {
		t.Fatal("replaced an unknown link")
	}
}
