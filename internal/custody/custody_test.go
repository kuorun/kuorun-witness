package custody

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/mldsa"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/testkit"
)

const challenge = "kuo.run/staging/enroll/a40a4664-689d-4526-b531-e73e2aca9240/ffabbd21-f7aa-4ffa-9f4b-ee1f42136420"

// checkProof verifies an enrolment answer as its recipient would.
func checkProof(t *testing.T, answer string, ed ed25519.PublicKey, pq *mldsa.PublicKey) {
	t.Helper()
	var p map[string]string
	if err := json.Unmarshal([]byte(answer), &p); err != nil || len(p) != 5 || p["name"] != "atlas" {
		t.Fatal("unexpected proof", err)
	}
	decode := func(name string) []byte { return testkit.Must(base64.StdEncoding.DecodeString(p[name])) }
	if !bytes.Equal(decode("ed25519"), ed) || !bytes.Equal(decode("mlDsa44"), pq.Bytes()) {
		t.Fatal("proof names other keys")
	}
	msg := []byte(challenge + "/" + p["ed25519"] + "/" + p["mlDsa44"])
	if !ed25519.Verify(ed, msg, decode("edProof")) || mldsa.Verify(pq, msg, decode("pqProof"), nil) != nil {
		t.Fatal("invalid proof")
	}
}

func TestLocalKeys(t *testing.T) {
	d := testkit.Config().Deployment
	log := testkit.NewLog(d.Log)
	root := t.TempDir()
	keys := testkit.Keys(t, testkit.Must(CreateHybrid(d, root, "atlas", log.Key)))
	opened := testkit.Must(Open(d, root, nil))
	if len(opened.Signers) != 2 || len(opened.Verifiers) != 3 || opened.Check != nil {
		t.Fatalf("unexpected keys %+v", opened)
	}
	ed := testkit.Must(installation.KeyBytes(keys[0]))
	pq := testkit.Must(mldsa.NewPublicKey(mldsa.MLDSA44(), testkit.Must(installation.KeyBytes(keys[1]))))
	checkProof(t, testkit.Must(ProveHybrid(d, root, challenge, nil)), ed, pq)
	signature := testkit.Must(base64.StdEncoding.DecodeString(testkit.Must(Prove(d, root, challenge))))
	if !testkit.Must(note.NewVerifier(keys[0])).Verify([]byte(challenge), signature) {
		t.Fatal("invalid classical proof")
	}
	for _, bad := range []string{
		"", "kuo.run/production/enroll/a40a4664-689d-4526-b531-e73e2aca9240/ffabbd21-f7aa-4ffa-9f4b-ee1f42136420",
		challenge + "\n", string(log.First()),
	} {
		if _, err := Prove(d, root, bad); err == nil {
			t.Errorf("signed %q", bad)
		}
		if _, err := ProveHybrid(d, root, bad, nil); err == nil {
			t.Errorf("signed %q", bad)
		}
	}
	if _, err := Create(d, root, "atlas", log.Key); err == nil {
		t.Fatal("installation replaced")
	}
	for _, name := range []string{"", "Atlas", "a/b", d.Log} {
		if _, err := Create(d, t.TempDir(), name, log.Key); err == nil {
			t.Errorf("accepted the name %q", name)
		}
	}
	if _, err := Create(d, t.TempDir(), "atlas", testkit.NewLog("other.example/log").Key); err == nil {
		t.Fatal("accepted the key of another log")
	}
}

func TestExternalKeys(t *testing.T) {
	d := testkit.Config().Deployment
	log, remote := testkit.NewLog(d.Log), testkit.NewKMS(t)
	root := t.TempDir()
	testkit.Must(CreateKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client))
	for _, name := range []string{installation.Private, installation.PrivateMLDSA} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatal("unexpected private material")
		}
	}
	checkProof(t, testkit.Must(ProveHybrid(d, root, challenge, remote.Client)), remote.Ed, remote.MLDSA)
	if _, err := Prove(d, root, challenge); err == nil {
		t.Fatal("classical proof with external keys")
	}
	keys := testkit.Must(Open(d, root, remote.Client))
	if err := keys.Check(); err != nil {
		t.Fatal(err)
	}
	if err := CheckLocal(root, keys.Identity); err != nil {
		t.Fatal("external keys have no private one here", err)
	}
	if _, err := CreateKMS(d, t.TempDir(), "atlas", log.Key, bytes.Replace(remote.Pins, []byte("staging"), []byte("production"), 1), remote.Client); err == nil {
		t.Fatal("wrong stage")
	}
	for _, change := range [][2]string{{"eu-central-1", "eu-west-3"}, {"000000000000", "000000000001"}} {
		if _, err := CreateKMS(d, t.TempDir(), "atlas", log.Key, bytes.Replace(remote.Pins, []byte(change[0]), []byte(change[1]), 1), remote.Client); err == nil {
			t.Fatal("keys of two regions or accounts")
		}
	}
	// Pins of other keys, and a local key next to external ones.
	pins := filepath.Join(root, installation.KMSPins)
	if err := os.WriteFile(pins, testkit.NewKMS(t).Pins, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(d, root, remote.Client); err == nil {
		t.Fatal("pins of another witness")
	}
	if err := os.WriteFile(pins, remote.Pins, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, installation.Private), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(d, root, remote.Client); err == nil || CheckLocal(root, keys.Identity) == nil {
		t.Fatal("mixed custody")
	}
}

func TestBindingSeparatesStages(t *testing.T) {
	id := installation.Identity{LogKey: "log", Public: "key"}
	staging := id.Binding(config.Deployment{Stage: config.Staging})
	if bytes.Equal(staging, id.Binding(config.Deployment{Stage: config.Production})) {
		t.Fatal("one binding for both stages")
	}
	// Existing installations depend on these exact bytes.
	if string(staging) != "log\nkey\n" {
		t.Fatalf("%q", staging)
	}
}
