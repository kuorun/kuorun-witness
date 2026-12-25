package policy

import (
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/witness"
)

const vectorFile = "testdata/vectors.json"

var update = flag.Bool("update", false, "sign new vectors with disposable keys")

// vectors are cases that another implementation of the policy can replay.
type vectors struct {
	Origin string
	Policy Policy
	Cases  []vector
}

type vector struct {
	Name       string
	Time       int64 // When the client looks at the checkpoint.
	Checkpoint string
	Valid      bool
}

func TestVectors(t *testing.T) {
	if *update {
		data := testkit.Must(json.MarshalIndent(newVectors(t), "", "\t"))
		if err := os.WriteFile(vectorFile, append(data, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
	var v vectors
	if err := json.Unmarshal(testkit.Must(os.ReadFile(vectorFile)), &v); err != nil || len(v.Cases) == 0 {
		t.Fatal("no vectors", err)
	}
	d := testkit.Must(config.NewDeployment(v.Policy.Stage, v.Origin))
	for _, c := range v.Cases {
		if err := v.Policy.VerifyAt(d, []byte(c.Checkpoint), time.Unix(c.Time, 0)); (err == nil) != c.Valid {
			t.Errorf("%s: valid is %v, want %v (%v)", c.Name, err == nil, c.Valid, err)
		}
	}
}

// newVectors asks three witnesses, one of them without ML-DSA-44, to cosign
// the same checkpoint.
func newVectors(t *testing.T) vectors {
	cfg := testkit.Config()
	log := testkit.NewLog(cfg.Log)
	checkpoint := log.Checkpoint(1, make([]byte, 32))
	p := Policy{Stage: cfg.Stage, Log: log.Key, Threshold: 3, QuorumPostQuantum: 2, QuorumBoth: 2, Organizations: map[string][]string{}}
	signatures := map[string]string{}
	for _, name := range []string{"atlas", "harbour", "library"} {
		root := t.TempDir()
		if name == "library" {
			p.Organizations[name] = []string{testkit.Must(custody.Create(cfg.Deployment, root, name, log.Key))}
		} else {
			p.Organizations[name] = testkit.Keys(t, testkit.Must(custody.CreateHybrid(cfg.Deployment, root, name, log.Key)))
		}
		w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
		signatures[name] = testkit.Post(w, testkit.Submission(0, nil, checkpoint)).Body.String()
		w.Close()
	}
	now := time.Now().Unix()
	all := checkpoint + signatures["atlas"] + signatures["harbour"] + signatures["library"]
	classical, _, _ := strings.Cut(signatures["harbour"], "\n")
	altered := []byte(all)
	altered[len(altered)-16] ^= 1
	return vectors{cfg.Log, p, []vector{
		{"every organization signs", now, all, true},
		{"another order of signatures", now, checkpoint + signatures["library"] + signatures["harbour"] + signatures["atlas"], true},
		{"unknown signatures are ignored", now, all + "— unknown.example " + strings.Repeat("A", 96) + "\n", true},
		{"one organization is missing", now, checkpoint + signatures["atlas"] + signatures["harbour"], false},
		{"one organization signs without ML-DSA-44", now, checkpoint + signatures["atlas"] + classical + "\n" + signatures["library"], false},
		{"a signature is repeated", now, all + classical + "\n", false},
		{"a pinned signature is invalid", now, string(altered), false},
		{"the tree size is altered", now, strings.Replace(all, "\n1\n", "\n2\n", 1), false},
		{"the log did not sign", now, checkpoint[:strings.Index(checkpoint, "\n\n")+2] + signatures["atlas"] + signatures["harbour"] + signatures["library"], false},
		{"cosignatures are older than a day", now + 25*3600, all, false},
		{"cosignatures come from the future", now - 3600, all, false},
	}}
}

// A proof of long ago is as good as when it was signed, and says since when.
func TestSignedLongAgo(t *testing.T) {
	var v vectors
	if err := json.Unmarshal(testkit.Must(os.ReadFile(vectorFile)), &v); err != nil {
		t.Fatal(err)
	}
	d, all := testkit.Must(config.NewDeployment(v.Policy.Stage, v.Origin)), v.Cases[0]
	at := time.Unix(all.Time, 0)
	cp, signed, err := v.Policy.Signed(d, []byte(all.Checkpoint), at.AddDate(5, 0, 0))
	if err != nil || cp.Size != 1 || signed.After(at) || at.Sub(signed) > time.Minute {
		t.Fatal(cp, signed, err)
	}
	if _, _, err := v.Policy.Signed(d, []byte(all.Checkpoint), at.Add(-time.Hour)); err != errQuorum {
		t.Fatal("cosignatures from the future", err)
	}
	for _, c := range v.Cases {
		if !c.Valid && c.Time == all.Time {
			if _, _, err := v.Policy.Signed(d, []byte(c.Checkpoint), at); err == nil {
				t.Error("accepted", c.Name)
			}
		}
	}
}

// The moment is that of the last vote that was needed, not of the first ones.
func TestMomentOfTheQuorum(t *testing.T) {
	p := Policy{Threshold: 2, QuorumPostQuantum: 1}
	votes := []vote{{owner{"a", false}, 10}, {owner{"b", false}, 20}, {owner{"b", true}, 30}, {owner{"c", false}, 40}}
	for until, want := range map[int64]bool{10: false, 20: false, 30: true, 40: true} {
		if p.enough(votes, func(v vote) bool { return v.at <= until }) != want {
			t.Error(until, want)
		}
	}
}

func TestCosignatures(t *testing.T) {
	var v vectors
	if err := json.Unmarshal(testkit.Must(os.ReadFile(vectorFile)), &v); err != nil {
		t.Fatal(err)
	}
	d, all := testkit.Must(config.NewDeployment(v.Policy.Stage, v.Origin)), v.Cases[0].Checkpoint
	body := strings.Index(all, "\n\n") + 2
	first := body + strings.Index(all[body:], "\n") + 1
	checkpoint, lines := all[:first], all[first:]
	if got := v.Policy.Cosignatures(d, checkpoint, lines); got != lines {
		t.Fatal(got)
	}
	altered := []byte(lines)
	altered[len(altered)-16] ^= 1
	last := strings.LastIndex(strings.TrimSuffix(lines, "\n"), "\n") + 1
	junk := "\n<html>\n— unknown.example " + strings.Repeat("A", 96) + "\n" + checkpoint
	if got := v.Policy.Cosignatures(d, checkpoint, string(altered)+junk); got != lines[:last] {
		t.Fatal(got)
	}
}

// A field that nobody reads would leave a weaker policy in force.
func TestPolicyFile(t *testing.T) {
	if p, err := Parse([]byte(`{"Log":"a","Threshold":2,"QuorumBoth":1}`)); err != nil || p.Threshold != 2 || p.QuorumBoth != 1 {
		t.Fatal(p, err)
	}
	for _, bad := range []string{`{"Threshold":2,"QuorumBoht":1}`, `{"Threshold":2} {}`, `{"Threshold":"2"}`, ``} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestInvalidPolicies(t *testing.T) {
	cfg := testkit.Config()
	log := testkit.NewLog(cfg.Log)
	root := t.TempDir()
	keys := testkit.Keys(t, testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", log.Key)))
	checkpoint := []byte(log.Checkpoint(1, make([]byte, 32)))
	for name, change := range map[string]func(*Policy){
		"another stage":        func(p *Policy) { p.Stage = config.Production },
		"another log":          func(p *Policy) { p.Log = testkit.NewLog("other.example/log").Key },
		"no threshold":         func(p *Policy) { p.Threshold = 0 },
		"post-quantum quorum":  func(p *Policy) { p.QuorumPostQuantum = 2 },
		"unnamed organization": func(p *Policy) { p.Organizations[""] = nil },
		"organization case":    func(p *Policy) { p.Organizations["Atlas"] = nil },
		"shared key":           func(p *Policy) { p.Organizations["harbour"] = keys[:1] },
		"renamed key": func(p *Policy) {
			p.Organizations["harbour"] = []string{strings.Replace(keys[1], "atlas", "harbour", 1)}
		},
		"unreadable key": func(p *Policy) { p.Organizations["harbour"] = []string{"harbour+00000000+AAAA"} },
	} {
		p := Policy{Stage: cfg.Stage, Log: log.Key, Threshold: 1, Organizations: map[string][]string{"atlas": keys}}
		if _, _, err := p.keys(cfg.Deployment); err != nil {
			t.Fatal(err)
		}
		change(&p)
		if err := p.Verify(cfg.Deployment, checkpoint); err != errPolicy {
			t.Errorf("%s: %v", name, err)
		}
	}
}
