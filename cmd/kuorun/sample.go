package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"

	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
)

const sampleKey = "log.private"

func onlyStaging(env environment) error {
	if env.Stage == config.Production {
		return errors.New("fixtures are staging only")
	}
	return nil
}

// sampleLog creates the key of a disposable log for the quick start.
func sampleLog(env environment, _ []string) error {
	if err := onlyStaging(env); err != nil {
		return err
	}
	private, public, err := note.GenerateKey(rand.Reader, env.Log)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(sampleKey, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(private)
	if closing := f.Close(); err == nil {
		err = closing
	}
	return printLine(env, public, err)
}

// sampleSubmissions signs two checkpoints of a log with one and two entries,
// and prints the body of both requests as a JSON list.
func sampleSubmissions(env environment, _ []string) error {
	if err := onlyStaging(env); err != nil {
		return err
	}
	private, err := os.ReadFile(sampleKey)
	if err != nil {
		return err
	}
	signer, err := note.NewSigner(string(private))
	if err != nil {
		return err
	}
	if signer.Name() != env.Log {
		return errors.New("the sample key belongs to another log")
	}
	checkpoint := func(size uint64, root []byte) (string, error) {
		cp := log.Checkpoint{Origin: env.Log, Size: size, Hash: root}
		signed, err := note.Sign(&note.Note{Text: string(cp.Marshal())}, signer)
		return string(signed), err
	}
	h := rfc6962.DefaultHasher
	one, two := h.HashLeaf([]byte("one")), h.HashLeaf([]byte("two"))
	first, err := checkpoint(1, one)
	if err != nil {
		return err
	}
	second, err := checkpoint(2, h.HashChildren(one, two))
	if err != nil {
		return err
	}
	out, err := json.Marshal([]string{
		"old 0\n\n" + first,
		"old 1\n" + base64.StdEncoding.EncodeToString(two) + "\n\n" + second,
	})
	if err != nil {
		return err
	}
	_, err = env.out.Write(out)
	return err
}
