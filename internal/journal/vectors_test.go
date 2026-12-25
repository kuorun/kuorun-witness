package journal

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"

	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
)

const vectorFile = "testdata/proofs.json"

var update = flag.Bool("update", false, "sign new vectors with disposable keys")

// vectors are proofs that another implementation can replay, such as the one
// that runs in a browser.
type vectors struct {
	Policy policy.Policy
	Cases  []vector
}

type vector struct {
	Name      string
	Time      int64 // When somebody checks the proof.
	Proof     string
	Policy    *policy.Policy `json:",omitempty"` // Instead of the common one.
	Valid     bool
	Witnessed int64  `json:",omitempty"`
	Event     string `json:",omitempty"`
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
	for _, c := range v.Cases {
		trust := v.Policy
		if c.Policy != nil {
			trust = *c.Policy
		}
		p, err := ParseProof([]byte(c.Proof))
		var got Verified
		if err == nil {
			got, err = p.Verify(trust, time.Unix(c.Time, 0))
		}
		if (err == nil) != c.Valid || c.Valid && (got.Witnessed.Unix() != c.Witnessed || string(got.Event) != c.Event) {
			t.Errorf("%s: %v %v", c.Name, got, err)
		}
	}
}

func newVectors(t *testing.T) vectors {
	dir, trust, _ := created(t, "atlas", "harbour")
	j := opened(t, dir)
	defer j.Close()
	for _, event := range []string{`{"tool":"read","path":"/a"}`, `{"tool":"refund","amount":20,"to":"Ana Nuñez"}`, `{"tool":"mail"}`, `{"tool":"stop"}`, `{"tool":"end"}`} {
		add(t, j, "%s", event)
	}
	j.round(t.Context())
	add(t, j, `{"tool":"later"}`)
	j.round(t.Context())
	good := testkit.Must(Prove(dir, 1))
	seen := testkit.Must(good.Verify(trust, time.Now()))
	later := testkit.Must(Prove(dir, 5))
	// Whoever has the key of a log can sign what a journal never writes.
	strange := map[string]string{
		"two events":                     `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"amount":20},"Event":{"amount":90}}`,
		"a repeated name":                `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"amount":20,"\u00` + `61mount":90}}`,
		"a repeated name inside":         `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"a":[{"b":1,"c":{},"b":2}]}}`,
		"a time that is a text":          `{"index":%d,"time":"2026-12-23, signed by all","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"amount":20}}`,
		"a day that never was":           `{"index":%d,"time":"2026-02-30T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"amount":20}}`,
		"a time with lines":              `{"index":%d,"time":"2026-12-23T10:00:00.000Z\nWitnessed by all","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"amount":20}}`,
		"a short salt":                   `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAA","event":{"amount":20}}`,
		"a salt in another way":          `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAB","event":{"amount":20}}`,
		"spaces":                         `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"amount": 20}}`,
		"another order":                  `{"index":%d,"salt":"AAAAAAAAAAAAAAAAAAAAAA","time":"2026-12-23T10:00:00.000Z","event":{"amount":20}}`,
		"an event that is a list":        `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":[20]}`,
		"too many levels":                `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"a":` + strings.Repeat("[", 98) + "1" + strings.Repeat("]", 98) + `}}`,
		"as many levels as there can be": `{"index":%d,"time":"2026-12-23T10:00:00.000Z","salt":"AAAAAAAAAAAAAAAAAAAAAA","event":{"a":` + strings.Repeat("[", 97) + "1" + strings.Repeat("]", 97) + `}}`,
	}
	names := slices.Sorted(maps.Keys(strange))
	first := j.size.Load()
	for i, name := range names {
		line := fmt.Appendf(nil, strange[name], first+uint64(i))
		if err := j.records.append(time.Now(), append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		j.pending, j.end = append(j.pending, rfc6962.DefaultHasher.HashLeaf(line)), j.records.at()
		j.size.Add(1)
	}
	j.round(t.Context())
	now := time.Now().Unix()

	valid := func(name string, at int64, p Proof) vector {
		v := testkit.Must(p.Verify(trust, time.Unix(at, 0)))
		return vector{Name: name, Time: at, Proof: p.String(), Valid: true, Witnessed: v.Witnessed.Unix(), Event: string(v.Event)}
	}
	invalid := func(name, text string) vector { return vector{Name: name, Time: now, Proof: text} }
	text := good.String()
	changed := good
	changed.Record = []byte(strings.Replace(string(good.Record), `"amount":20`, `"amount":90`, 1))
	number := good
	number.Index = 2
	tree := good
	tree.Checkpoint = later.Checkpoint
	path := good
	path.Hashes = append([][]byte{}, good.Hashes[1:]...)
	signatures := strings.SplitAfter(strings.TrimSuffix(string(good.Checkpoint), "\n"), "\n")
	fewer := good
	fewer.Checkpoint = []byte(strings.Join(signatures[:len(signatures)-1], ""))
	repeated := good
	repeated.Checkpoint = []byte(string(good.Checkpoint) + signatures[len(signatures)-2])
	unknown := good
	unknown.Checkpoint = []byte(string(good.Checkpoint) + "— unknown.example " + strings.Repeat("A", 96) + "\n")
	broken := []byte(text)
	broken[len(broken)-16] ^= 1
	size := good
	size.Checkpoint = []byte(strings.Replace(string(good.Checkpoint), "\n5\n", "\n6\n", 1))

	strict := trust
	strict.Threshold = 3
	enigm := trust
	enigm.Threshold = 2
	enigm.Organizations = map[string][]string{"atlas": trust.Organizations["atlas"], "enigm": trust.Organizations["harbour"]}
	one := trust
	one.Threshold, one.QuorumPostQuantum, one.QuorumBoth = 1, 0, 0
	one.Organizations = map[string][]string{"atlas": trust.Organizations["atlas"][:1]}
	another := trust
	another.Log = testkit.NewLog(staging.Log).Key

	all := []vector{
		valid("one action", now, good),
		valid("years later", now+5*365*86400, good),
		valid("the last record", now, later),
		valid("an unknown signature is ignored", now, unknown),
		invalid("another action", changed.String()),
		invalid("another number", number.String()),
		invalid("another tree", tree.String()),
		invalid("a hash is missing", path.String()),
		invalid("one organization signs with one key only", fewer.String()),
		invalid("a signature is repeated", repeated.String()),
		invalid("a pinned signature is invalid", string(broken)),
		invalid("the size is altered", size.String()),
		invalid("another version", strings.Replace(text, "@v1", "@v2", 1)),
		invalid("without the record", strings.Replace(text, "extra ", "other ", 1)),
		invalid("a number with zeros", strings.Replace(text, "index 1", "index 01", 1)),
		{Name: "before it was signed", Time: seen.Witnessed.Unix() - 3600, Proof: text},
		{Name: "the policy asks for more", Time: now, Proof: text, Policy: &strict},
		{Name: "the operator of the network does not count", Time: now, Proof: text, Policy: &enigm},
		{Name: "the policy has another log", Time: now, Proof: text, Policy: &another},
		{Name: "a policy with one key", Time: now, Proof: text, Policy: &one, Valid: true, Witnessed: seen.Witnessed.Unix(), Event: string(seen.Event)},
	}
	for i, name := range names {
		p := testkit.Must(Prove(dir, first+uint64(i)))
		if strings.HasPrefix(name, "as many") {
			all = append(all, valid(name, now, p))
		} else {
			all = append(all, invalid(name, p.String()))
		}
	}
	return vectors{trust, all}
}

// What a terminal obeys or does not show is written with escapes.
func TestVisible(t *testing.T) {
	for event, want := range map[string]string{
		`{"a":"Ana Nuñez 日本 😀 ."}`:                     `{"a":"Ana Nuñez 日本 😀 ."}`,
		"{\"a\":\"\u202e\u009b\x7f\u2028\U000e0041\"}": `{"a":"\\u202e\\u009b\\u007f\\u2028\\udb40\\udc41"}`,
	} {
		if got := Visible([]byte(event)); got != strings.ReplaceAll(want, `\\`, `\`) {
			t.Errorf("%q", got)
		}
	}
}
