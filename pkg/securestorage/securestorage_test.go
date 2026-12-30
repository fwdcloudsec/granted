package securestorage

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/99designs/keyring"
	"github.com/fwdcloudsec/granted/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// capturingFileKeyringPasswordFunc returns a fresh password func and a
// pointer to the warnings it emits.
func capturingFileKeyringPasswordFunc() (keyring.PromptFunc, *[]string) {
	var warnings []string
	fn := newFileKeyringPasswordFunc(func(template string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(template, args...))
	})
	return fn, &warnings
}

func TestFileKeyringPassword(t *testing.T) {
	tests := []struct {
		name         string
		password     string
		wantWarnings int
	}{
		{name: "empty password warns once", password: "", wantWarnings: 1},
		{name: "password set does not warn", password: "s3cret", wantWarnings: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			passwordFunc, warnings := capturingFileKeyringPasswordFunc()
			t.Setenv(fileKeyringPasswordEnvVar, tt.password)

			for i := 0; i < 3; i++ {
				got, err := passwordFunc("Enter passphrase")
				require.NoError(t, err)
				assert.Equal(t, tt.password, got)
			}

			assert.Len(t, *warnings, tt.wantWarnings)
			for _, w := range *warnings {
				assert.Contains(t, w, fileKeyringPasswordEnvVar)
			}
		})
	}
}

// TestFileKeyringPasswordWithFileBackend checks the warning is emitted when
// the keyring library actually uses the file backend.
func TestFileKeyringPasswordWithFileBackend(t *testing.T) {
	passwordFunc, warnings := capturingFileKeyringPasswordFunc()
	t.Setenv(fileKeyringPasswordEnvVar, "")

	ring, err := keyring.Open(keyring.Config{
		AllowedBackends:  []keyring.BackendType{keyring.FileBackend},
		FileDir:          t.TempDir(),
		FilePasswordFunc: passwordFunc,
	})
	require.NoError(t, err)
	assert.Empty(t, *warnings, "opening the keyring should not warn")

	require.NoError(t, ring.Set(keyring.Item{Key: "key", Data: []byte("value")}))
	item, err := ring.Get("key")
	require.NoError(t, err)
	assert.Equal(t, []byte("value"), item.Data)

	assert.Len(t, *warnings, 1)
}

// storageOperationsChildEnvVar marks the child process started by
// TestFileKeyringPasswordWarnsOncePerProcess.
const storageOperationsChildEnvVar = "GRANTED_TEST_FILE_KEYRING_CHILD"

// TestFileKeyringPasswordWarnsOncePerProcess checks that SecureStorage, which
// reopens the keyring for every operation, still warns only once. The guard
// lives for the whole process and cannot be reset, so the operations run in a
// child process: any other test that had already used the file backend would
// otherwise have spent it.
func TestFileKeyringPasswordWarnsOncePerProcess(t *testing.T) {
	if os.Getenv(storageOperationsChildEnvVar) == "1" {
		runFileKeyringStorageOperations(t)
		return
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv(fileKeyringPasswordEnvVar, "")
	t.Setenv(storageOperationsChildEnvVar, "1")

	require.NoError(t, config.SetupConfigFolder())
	backend := string(keyring.FileBackend)
	cfg := config.Config{Keyring: &config.KeyringConfig{Backend: &backend}}
	require.NoError(t, cfg.Save())

	cmd := exec.Command(os.Args[0], "-test.run=^TestFileKeyringPasswordWarnsOncePerProcess$")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "child process output:\n%s", out)

	assert.Equal(t, 1, strings.Count(string(out), "without a password"), "child process output:\n%s", out)
}

// runFileKeyringStorageOperations runs in the child process. It uses two
// SecureStorage values and several kinds of operation, each of which opens
// the keyring again.
func runFileKeyringStorageOperations(t *testing.T) {
	for _, suffix := range []string{"first", "second"} {
		storage := SecureStorage{StorageSuffix: suffix}
		require.NoError(t, storage.Store("key", "value"))

		var got string
		require.NoError(t, storage.Retrieve("key", &got))
		assert.Equal(t, "value", got)

		found, err := storage.HasKey("key")
		require.NoError(t, err)
		assert.True(t, found)

		items, err := storage.List()
		require.NoError(t, err)
		assert.Len(t, items, 1)
	}
}
