package securestorage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/99designs/keyring"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/fwdcloudsec/granted/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useFileKeyring writes a config file to a temporary home folder, so that the test doesn't use the keyring of the user.
func useFileKeyring(t *testing.T, fileDir string) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", "")

	require.NoError(t, config.SetupConfigFolder())
	folder, err := config.GrantedConfigFolder()
	require.NoError(t, err)

	cfg := "[Keyring]\nBackend = \"file\"\n" + fileDir
	require.NoError(t, os.WriteFile(filepath.Join(folder, "config"), []byte(cfg), 0600))
}

func TestIAMCredentialsClearCachedCredentials(t *testing.T) {
	oldCreds := aws.Credentials{AccessKeyID: "OLD", SecretAccessKey: "old"}
	newCreds := aws.Credentials{AccessKeyID: "NEW", SecretAccessKey: "new"}

	iam := NewSecureIAMCredentialStorage()
	cache := NewSecureSessionCredentialStorage()

	t.Run("update", func(t *testing.T) {
		useFileKeyring(t, "")
		require.NoError(t, iam.StoreCredentials("test", oldCreds))
		require.NoError(t, cache.StoreCredentials("test", oldCreds))

		require.NoError(t, iam.StoreCredentials("test", newCreds))

		_, err := cache.GetCredentials("test")
		assert.ErrorIs(t, err, keyring.ErrKeyNotFound)
		got, err := iam.GetCredentials("test")
		require.NoError(t, err)
		assert.Equal(t, newCreds, got)
	})

	t.Run("remove", func(t *testing.T) {
		useFileKeyring(t, "")
		require.NoError(t, iam.StoreCredentials("test", oldCreds))
		require.NoError(t, cache.StoreCredentials("test", oldCreds))

		require.NoError(t, iam.ClearCredentials("test"))

		_, err := cache.GetCredentials("test")
		assert.ErrorIs(t, err, keyring.ErrKeyNotFound)
		_, err = iam.GetCredentials("test")
		assert.ErrorIs(t, err, keyring.ErrKeyNotFound)
	})

	// with a custom FileDir both storages use the same files
	t.Run("update and remove with a shared folder", func(t *testing.T) {
		useFileKeyring(t, "FileDir = \"~/keyring\"\n")
		require.NoError(t, iam.StoreCredentials("test", oldCreds))
		require.NoError(t, iam.StoreCredentials("test", newCreds))

		got, err := iam.GetCredentials("test")
		require.NoError(t, err)
		assert.Equal(t, newCreds, got)

		require.NoError(t, iam.ClearCredentials("test"))
		_, err = iam.GetCredentials("test")
		assert.ErrorIs(t, err, keyring.ErrKeyNotFound)
	})
}
