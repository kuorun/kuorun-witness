package observer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"kuo.run/witness/internal/cloud"
)

const minRetentionDays = 90

// ObjectStore is the part of S3 that the archive needs.
type ObjectStore interface {
	GetObjectLockConfiguration(context.Context, *s3.GetObjectLockConfigurationInput, ...func(*s3.Options)) (*s3.GetObjectLockConfigurationOutput, error)
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

var accountID = regexp.MustCompile("^[0-9]{12}$")

// Archive copies the last record to a bucket that nobody can overwrite or
// shorten, and returns the object key and version. Nil selects Amazon S3.
func (o *Observer) Archive(store ObjectStore, bucket, owner string) (key, version string, err error) {
	record, id, err := o.Head()
	if err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(record)
	validBucket := regexp.MustCompile("^kuorun-" + o.deployment.Stage + "-[a-z0-9-]{3,42}$")
	if err != nil || identifier(raw) != id || !validBucket.MatchString(bucket) || !accountID.MatchString(owner) {
		return "", "", errors.New("invalid archive destination or record")
	}
	if store == nil {
		cfg, err := cloud.AWS("eu-central-1")
		if err != nil {
			return "", "", errors.New("archive configuration unavailable")
		}
		store = s3.NewFromConfig(cfg, func(o *s3.Options) { o.BaseEndpoint = nil })
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := checkRetention(ctx, store, bucket, owner); err != nil {
		return "", "", err
	}
	key = fmt.Sprintf("checkpoints/%s/%020d-%s.json", record.Policy, record.Size, id)
	out, err := store.PutObject(ctx, &s3.PutObjectInput{
		Bucket:              &bucket,
		ExpectedBucketOwner: &owner,
		Key:                 &key,
		IfNoneMatch:         aws.String("*"),
		Body:                bytes.NewReader(raw),
		ContentType:         aws.String("application/json"),
		ChecksumAlgorithm:   types.ChecksumAlgorithmSha256,
	})
	if err != nil || out == nil || aws.ToString(out.VersionId) == "" || aws.ToString(out.VersionId) == "null" {
		return "", "", errors.New("immutable upload not confirmed")
	}
	return key, *out.VersionId, nil
}

func checkRetention(ctx context.Context, store ObjectStore, bucket, owner string) error {
	reply, err := store.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: &bucket, ExpectedBucketOwner: &owner})
	if err != nil || reply == nil || reply.ObjectLockConfiguration == nil {
		return errors.New("cannot verify Object Lock")
	}
	lock := reply.ObjectLockConfiguration
	if lock.ObjectLockEnabled != types.ObjectLockEnabledEnabled || lock.Rule == nil || lock.Rule.DefaultRetention == nil ||
		lock.Rule.DefaultRetention.Mode != types.ObjectLockRetentionModeCompliance || aws.ToInt32(lock.Rule.DefaultRetention.Days) < minRetentionDays {
		return fmt.Errorf("archive requires at least %d days of default COMPLIANCE retention", minRetentionDays)
	}
	return nil
}
