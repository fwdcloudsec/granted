package securestorage

import (
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/common-fate/clio"
)

type IAMCredentialsSecureStorage struct {
	SecureStorage SecureStorage
}

func NewSecureIAMCredentialStorage() IAMCredentialsSecureStorage {
	return IAMCredentialsSecureStorage{
		SecureStorage: SecureStorage{
			StorageSuffix: "aws-iam-credentials",
		},
	}
}

func (i *IAMCredentialsSecureStorage) GetCredentials(profile string) (credentials aws.Credentials, err error) {
	err = i.SecureStorage.Retrieve(profile, &credentials)
	return
}

// StoreCredentials stores the credentials, and clears the cached credentials of the profile.
func (i *IAMCredentialsSecureStorage) StoreCredentials(profile string, credentials aws.Credentials) (err error) {
	clearCachedCredentials(profile)
	err = i.SecureStorage.Store(profile, &credentials)
	return
}

// ClearCredentials removes the credentials, and clears the cached credentials of the profile.
func (i *IAMCredentialsSecureStorage) ClearCredentials(profile string) error {
	err := i.SecureStorage.Clear(profile)
	clearCachedCredentials(profile)
	return err
}

// clearCachedCredentials removes the profile from the session credential cache.
// IAM user credentials don't expire, so without this the old credentials would be used from the cache forever.
//
// With a custom keyring config both storages can use the same location and key. So call it before
// the IAM credentials are written, and after they are removed.
func clearCachedCredentials(profile string) {
	cache := NewSecureSessionCredentialStorage()
	has, err := cache.SecureStorage.HasKey(profile)
	if err == nil && has {
		err = cache.SecureStorage.Clear(profile)
	}
	if err != nil {
		clio.Warnf("Error clearing cached credentials for %s, the old credentials might still be used: %s", profile, err)
	}
}
