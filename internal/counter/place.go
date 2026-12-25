package counter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"kuo.run/witness/internal/cloud"
	"kuo.run/witness/internal/durable"
)

// maxValue is more than any number has.
const maxValue = 256

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	bucketPath = regexp.MustCompile(`^(/[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}){0,8}/?$`)
	regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
)

// Open returns the place of an address, for the witness with that identifier.
// The address is a directory of another host or a bucket:
//
//	/mnt/elsewhere
//	s3://bucket/path?region=eu-central-1
func Open(address, id string) (Place, error) {
	if filepath.IsAbs(address) {
		return folder(filepath.Join(address, id)), nil
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "s3" || u.User != nil || u.Fragment != "" ||
		!bucketName.MatchString(u.Host) || !bucketPath.MatchString(u.Path) {
		return nil, errors.New("KUO_COUNTER must be an absolute directory or s3://BUCKET/PATH?region=REGION")
	}
	query := u.Query()
	region := query.Get("region")
	if len(query) != 1 || !regionName.MatchString(region) {
		return nil, errors.New("KUO_COUNTER needs the region of the bucket, as in ?region=eu-central-1")
	}
	cfg, err := cloud.AWS(region)
	if err != nil {
		return nil, errors.New("AWS configuration unavailable")
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) { o.BaseEndpoint = nil })
	return Bucket(client, u.Host, path.Join(strings.Trim(u.Path, "/"), id)), nil
}

// folder is a file in a directory that another host stores.
type folder string

func (f folder) Read(context.Context) (value, version string, err error) {
	// Without its directory nothing can be said about the number.
	if _, err := os.Stat(filepath.Dir(string(f))); err != nil {
		return "", "", err
	}
	raw, err := os.ReadFile(string(f))
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	value = strings.TrimSuffix(string(raw), "\n")
	return value, value, nil
}

func (f folder) Write(ctx context.Context, value, version string) (string, error) {
	// A shared file system only locks files that are open for writing.
	lock, err := os.OpenFile(string(f)+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return "", fmt.Errorf("in use: %w", err)
	}
	_, current, err := f.Read(ctx)
	if err != nil {
		return "", err
	}
	if current != version {
		return "", errors.New("it changed meanwhile")
	}
	return value, durable.Write(string(f), []byte(value+"\n"))
}

// Objects is the part of Amazon S3 that the counter needs.
type Objects interface {
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

type object struct {
	store       Objects
	bucket, key string
}

// Bucket is an object that is only replaced when it is still the one read
// before.
func Bucket(store Objects, bucket, key string) Place { return object{store, bucket, key} }

func (o object) Read(ctx context.Context) (value, version string, err error) {
	reply, err := o.store.GetObject(ctx, &s3.GetObjectInput{Bucket: &o.bucket, Key: &o.key})
	var missing *types.NoSuchKey
	if errors.As(err, &missing) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	defer reply.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(reply.Body, maxValue))
	if err != nil {
		return "", "", err
	}
	if version = aws.ToString(reply.ETag); version == "" {
		return "", "", errors.New("answer without a version")
	}
	return strings.TrimSuffix(string(raw), "\n"), version, nil
}

func (o object) Write(ctx context.Context, value, version string) (string, error) {
	in := &s3.PutObjectInput{
		Bucket:            &o.bucket,
		Key:               &o.key,
		Body:              strings.NewReader(value + "\n"),
		ContentType:       aws.String("text/plain"),
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	}
	if version == "" {
		in.IfNoneMatch = aws.String("*")
	} else {
		in.IfMatch = &version
	}
	reply, err := o.store.PutObject(ctx, in)
	if err != nil {
		return "", err
	}
	if aws.ToString(reply.ETag) == "" {
		return "", errors.New("answer without a version")
	}
	return *reply.ETag, nil
}
