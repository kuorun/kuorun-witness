package limits

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/testkit"
)

const (
	firstClient  = "0b0ba2f0-6f3c-4c3e-9a51-3c9b8f6a1d10"
	secondClient = "7c1de0b4-52f7-4d1b-8f0e-2f4f0f2b9e21"
)

// reservations returns what the console would export for a witness.
func reservations(t *testing.T, change func(*Reservations), allocations ...Allocation) []byte {
	t.Helper()
	d := testkit.Config().Deployment
	r := Reservations{Profile: "kuorun-reservations-staging-v2", Node: "atlas-01", Allocations: allocations}
	r.Policy = Policy{Revision: "ffabbd21-f7aa-4ffa-9f4b-ee1f42136420", Origin: d.Log, Ed: strings.Repeat("A", 43) + "=", Slots: 2, RPM: 50, PerClient: 30}
	f := File{Stage: d.Stage, Node: r.Node, Policy: r.Policy}
	for _, a := range allocations {
		f.Clients = append(f.Clients, Client{ID: a.ID, RPM: a.RPM})
	}
	r.Policy.Checksum = f.checksum()
	if change != nil {
		change(&r)
	}
	return testkit.Must(json.Marshal(r))
}

func read(t *testing.T, path ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(path...))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAllocate(t *testing.T) {
	cfg := testkit.Config()
	dir := t.TempDir()
	step := func(name string) string { return filepath.Join(dir, name) }
	load := func(name string) *Quota {
		t.Helper()
		cfg.Clients = filepath.Join(step(name), limitsFile)
		return testkit.Must(Load(cfg))
	}

	// Without reservations only the operator can submit.
	testkit.Must(Allocate(cfg.Deployment, reservations(t, nil), step("empty"), ""))
	probe := read(t, step("empty"), calibration)
	if q := load("empty"); status(q, "Bearer "+probe) != 0 || status(q, "Bearer "+probe) != 429 {
		t.Fatal("calibration token")
	}

	one := Allocation{ID: firstClient, Client: "Northwind", RPM: 20}
	two := Allocation{ID: secondClient, Client: "Contoso", RPM: 30}
	testkit.Must(Allocate(cfg.Deployment, reservations(t, nil, one), step("first"), step("empty")))
	token := read(t, step("first"), firstClient)
	if q := load("first"); status(q, "Bearer "+token) != 0 || status(q, "Bearer "+probe) != 401 {
		t.Fatal("the first reservation ends the calibration")
	}

	// A new reservation does not change the token of the others.
	r := testkit.Must(Allocate(cfg.Deployment, reservations(t, nil, one, two), step("second"), step("first")))
	if !r.Allocations[0].Kept || r.Allocations[1].Kept || read(t, step("second"), firstClient) != token {
		t.Fatal("previous token")
	}
	q := load("second")
	if status(q, "Bearer "+token) != 0 || status(q, "Bearer "+read(t, step("second"), secondClient)) != 0 {
		t.Fatal("both clients")
	}
	if strings.Contains(read(t, step("second"), limitsFile), token) {
		t.Fatal("the limits file has a token")
	}
	for _, name := range []string{limitsFile, firstClient, secondClient} {
		if info := testkit.Must(os.Stat(filepath.Join(step("second"), name))); info.Mode().Perm() != 0600 {
			t.Fatal(name, info.Mode())
		}
	}

	// Without the previous directory every token is new.
	testkit.Must(Allocate(cfg.Deployment, reservations(t, nil, one), step("rotated"), ""))
	if read(t, step("rotated"), firstClient) == token {
		t.Fatal("token not rotated")
	}
}

func TestAllocateRefuses(t *testing.T) {
	d := testkit.Config().Deployment
	one := Allocation{ID: firstClient, RPM: 20}
	two := Allocation{ID: secondClient, RPM: 30}
	dir := filepath.Join(t.TempDir(), "limits")
	for name, export := range map[string][]byte{
		"text":            []byte("{"),
		"stage":           reservations(t, func(r *Reservations) { r.Profile = "kuorun-reservations-production-v2" }, one),
		"origin":          reservations(t, func(r *Reservations) { r.Policy.Origin = "other.example/log" }, one),
		"checksum":        reservations(t, func(r *Reservations) { r.Allocations[0].RPM++ }, one),
		"path":            reservations(t, nil, Allocation{ID: "../escape", RPM: 1}),
		"repeated":        reservations(t, nil, one, one),
		"no limit":        reservations(t, nil, Allocation{ID: firstClient}),
		"over one client": reservations(t, nil, Allocation{ID: firstClient, RPM: 31}),
		"over the total":  reservations(t, func(r *Reservations) { r.Policy.RPM = 40 }, one, two),
		"over the slots":  reservations(t, func(r *Reservations) { r.Policy.Slots = 1 }, one, two),
	} {
		if _, err := Allocate(d, export, dir, ""); err == nil {
			t.Error("accepted", name)
		}
	}
	valid := reservations(t, nil, one)
	if _, err := Allocate(d, valid, dir, t.TempDir()); err == nil {
		t.Error("previous directory without limits")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a refused export left files", err)
	}
	testkit.Must(Allocate(d, valid, dir, ""))
	if _, err := Allocate(d, valid, dir, ""); err == nil {
		t.Error("replaced a directory in use")
	}
	if err := os.WriteFile(filepath.Join(dir, firstClient), []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Allocate(d, valid, dir+"-next", dir); err == nil {
		t.Error("invalid previous token")
	}
	if _, err := Allocate(config.Deployment{Stage: config.Production, Log: d.Log}, valid, dir+"-next", ""); err == nil {
		t.Error("staging reservations in production")
	}
}
