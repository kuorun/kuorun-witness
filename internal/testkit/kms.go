package testkit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/mldsa"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

const keyARN = "arn:aws:kms:eu-central-1:000000000000:key/00000000-0000-0000-0000-00000000000"

// KMS answers the requests of the real AWS client from memory.
type KMS struct {
	Client *kms.Client
	Ed     ed25519.PublicKey
	MLDSA  *mldsa.PublicKey
	Pins   []byte // Pins file of both keys in staging.

	Down   atomic.Bool            // The ML-DSA key does not answer.
	Forged atomic.Bool            // The ML-DSA key returns an invalid signature.
	Error  atomic.Pointer[string] // Code that both keys answer.
	Behind atomic.Int64           // Seconds between the clock of the service and the local one.
	Delay  atomic.Int64           // Nanoseconds that each signature takes.
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) Do(r *http.Request) (*http.Response, error) { return f(r) }

// NewKMS creates two keys.
func NewKMS(t *testing.T) *KMS {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pq := Must(mldsa.GenerateKey(mldsa.MLDSA44()))
	encode := base64.StdEncoding.EncodeToString
	k := &KMS{Ed: public, MLDSA: pq.PublicKey()}
	k.Pins = Must(json.Marshal(map[string]string{
		"Stage": "staging", "EdARN": keyARN + "1", "PQARN": keyARN + "2",
		"EdPublic": encode(public), "PQPublic": encode(pq.PublicKey().Bytes()),
	}))
	answer := func(r *http.Request) (*http.Response, error) {
		var in struct {
			KeyId, MessageType, SigningAlgorithm string
			Message                              []byte
		}
		if r.Header.Get("X-Amz-Target") != "TrentService.Sign" || json.NewDecoder(r.Body).Decode(&in) != nil || in.MessageType != "RAW" {
			t.Error("unexpected SDK request")
			return nil, io.ErrUnexpectedEOF
		}
		time.Sleep(time.Duration(k.Delay.Load()))
		if code := k.Error.Load(); code != nil {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": {"application/x-amz-json-1.1"}},
				Body:       io.NopCloser(bytes.NewReader(Must(json.Marshal(map[string]string{"__type": *code, "message": "refused for arn:aws:iam::000000000000:role/host"})))),
			}, nil
		}
		var signature []byte
		switch {
		case in.KeyId == keyARN+"1" && in.SigningAlgorithm == "ED25519_SHA_512":
			signature = ed25519.Sign(private, in.Message)
		case in.KeyId == keyARN+"2" && in.SigningAlgorithm == "ML_DSA_SHAKE_256":
			if k.Down.Load() {
				return nil, io.ErrUnexpectedEOF
			}
			signature = Must(pq.Sign(nil, in.Message, nil))
			if k.Forged.Load() {
				signature[0] ^= 1
			}
		default:
			t.Error("wrong key or algorithm")
			return nil, io.ErrUnexpectedEOF
		}
		out := Must(json.Marshal(map[string]any{"KeyId": in.KeyId, "SigningAlgorithm": in.SigningAlgorithm, "Signature": signature}))
		date := time.Now().Add(-time.Duration(k.Behind.Load()) * time.Second)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/x-amz-json-1.1"}, "Date": {date.UTC().Format(http.TimeFormat)}},
			Body:       io.NopCloser(bytes.NewReader(out)),
		}, nil
	}
	k.Client = kms.NewFromConfig(aws.Config{Region: "eu-central-1", Credentials: aws.AnonymousCredentials{}, RetryMaxAttempts: 1, HTTPClient: roundTrip(answer)})
	return k
}
