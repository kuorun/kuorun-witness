package observer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/transparency-dev/merkle/rfc6962"

	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/witness"
)

func TestObserverContinuity(t *testing.T) {
	cfg := testkit.Config()
	log, root := testkit.NewLog(cfg.Log), t.TempDir()
	keys := testkit.Keys(t, testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", log.Key)))
	w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
	defer w.Close()
	submit := func(body, checkpoint string) []byte {
		t.Helper()
		r := testkit.Post(w, body)
		if r.Code != 200 {
			t.Fatal("submission", r.Code)
		}
		return []byte(checkpoint + r.Body.String())
	}
	checkpoint := log.Checkpoint(1, make([]byte, 32))
	first := submit(testkit.Submission(0, nil, checkpoint), checkpoint)

	p := policy.Policy{Stage: cfg.Stage, Log: log.Key, Threshold: 1, QuorumBoth: 1, QuorumPostQuantum: 1, Organizations: map[string][]string{"atlas": keys}}
	dir := filepath.Join(t.TempDir(), "outside")
	o := testkit.Must(New(cfg.Deployment, testkit.Must(json.Marshal(p)), dir))
	if _, err := o.Observe(first, nil); err == nil {
		t.Fatal("implicit trust on first use")
	}
	id := testkit.Must(o.Start(first))
	if _, err := o.Start(first); err == nil {
		t.Fatal("second bootstrap")
	}
	if testkit.Must(o.Observe(first, nil)) != id {
		t.Fatal("duplicate observation")
	}

	leaf := rfc6962.DefaultHasher.HashLeaf([]byte("next"))
	next := log.Checkpoint(2, rfc6962.DefaultHasher.HashChildren(make([]byte, 32), leaf))
	second := submit(testkit.Submission(1, [][]byte{leaf}, next), next)
	for _, bad := range [][][]byte{nil, {make([]byte, 32)}, {leaf, leaf}} {
		if _, err := o.Observe(second, bad); err == nil {
			t.Fatal("bad consistency proof")
		}
	}
	if _, err := o.Observe([]byte(next), [][]byte{leaf}); err == nil {
		t.Fatal("missing cosignatures")
	}
	last := testkit.Must(o.Observe(second, [][]byte{leaf}))
	if count, err := o.Audit(last); err != nil || count != 2 {
		t.Fatal("failed archive replay", err)
	}
	if _, err := o.Audit(id); err == nil {
		t.Fatal("unexpected external reference accepted")
	}
	if _, err := o.Observe(first, nil); err == nil {
		t.Fatal("rollback")
	}
	record, got, err := o.Head()
	if err != nil || got != last || record.Previous != id || !bytes.Equal(record.Note, second) {
		t.Fatal("wrong archived note")
	}

	a := &archive{days: 30}
	put := func() error {
		_, _, err := o.Archive(a, "kuorun-staging-archive", "000000000000")
		return err
	}
	if put() == nil || a.writes != 0 {
		t.Fatal("short retention")
	}
	a.days = 90
	if err := put(); err != nil || a.writes != 1 || a.id != last {
		t.Fatal("upload", err)
	}
	a.unversioned = true
	if put() == nil {
		t.Fatal("missing version")
	}

	if err := os.Remove(filepath.Join(dir, id+".json")); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Audit(last); err == nil {
		t.Fatal("incomplete chain")
	}
	if err := durable.Write(filepath.Join(dir, last+".json"), []byte("interrupted")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.Head(); err == nil {
		t.Fatal("damaged archive accepted")
	}
}

// archive is a bucket that remembers the last record.
type archive struct {
	days        int32
	writes      int
	id          string
	unversioned bool
}

func (a *archive) GetObjectLockConfiguration(_ context.Context, in *s3.GetObjectLockConfigurationInput, _ ...func(*s3.Options)) (*s3.GetObjectLockConfigurationOutput, error) {
	if aws.ToString(in.ExpectedBucketOwner) != "000000000000" {
		return nil, io.ErrUnexpectedEOF
	}
	return &s3.GetObjectLockConfigurationOutput{ObjectLockConfiguration: &types.ObjectLockConfiguration{
		ObjectLockEnabled: types.ObjectLockEnabledEnabled,
		Rule:              &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeCompliance, Days: &a.days}},
	}}, nil
}

func (a *archive) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	a.writes++
	a.id = fmt.Sprintf("%x", sha256.Sum256(testkit.Must(io.ReadAll(in.Body))))
	if aws.ToString(in.IfNoneMatch) != "*" || !strings.HasSuffix(aws.ToString(in.Key), a.id+".json") || aws.ToString(in.ExpectedBucketOwner) != "000000000000" {
		return nil, io.ErrUnexpectedEOF
	}
	if a.unversioned {
		return &s3.PutObjectOutput{}, nil
	}
	return &s3.PutObjectOutput{VersionId: aws.String("v1")}, nil
}
