package cfaws

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/fwdcloudsec/granted/pkg/securestorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSSOTokenCacheRoundTrip(t *testing.T) {
	for _, refreshable := range []bool{false, true} {
		name := "legacy"
		if refreshable {
			name = "refreshable session"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			cfg := config.SharedConfig{SSOStartURL: "https://example.awsapps.com/start", SSORegion: "ap-southeast-2"}
			token := securestorage.SSOToken{
				AccessToken: "access", Expiry: time.Now().UTC().Truncate(time.Second).Add(time.Hour), Region: cfg.SSORegion,
			}
			want := map[string]string{
				"accessToken": "access", "expiresAt": token.Expiry.Format(time.RFC3339),
				"ssoSessionName": "", "startUrl": cfg.SSOStartURL, "region": cfg.SSORegion,
			}
			key := cfg.SSOStartURL
			if refreshable {
				cfg.SSOStartURL, cfg.SSORegion = "", ""
				cfg.SSOSessionName = "work"
				cfg.SSOSession = &config.SSOSession{Name: "work", SSOStartURL: want["startUrl"], SSORegion: want["region"]}
				refresh := "refresh"
				token.RefreshToken, token.ClientID, token.ClientSecret = &refresh, "client", "secret"
				token.RegistrationExpiresAt = token.Expiry.Add(24 * time.Hour)
				want["ssoSessionName"], key = "work", "work"
				want["refreshToken"], want["clientId"], want["clientSecret"] = refresh, "client", "secret"
				want["registrationExpiresAt"] = token.RegistrationExpiresAt.Format(time.RFC3339)
			}
			require.NoError(t, CreatePlainTextSSO(cfg, &token).DumpToCacheDirectory())
			filename, err := getCacheFileName(key)
			require.NoError(t, err)
			cacheFile := filepath.Join(os.Getenv("HOME"), ".aws", "sso", "cache", filename)
			data, err := os.ReadFile(cacheFile)
			require.NoError(t, err)
			var got map[string]string
			require.NoError(t, json.Unmarshal(data, &got))
			assert.Equal(t, want, got)
			info, err := os.Stat(cacheFile)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
			imported := GetValidSSOTokenFromPlaintextCache(want["startUrl"])
			require.NotNil(t, imported)
			assert.Equal(t, token, *imported)
			require.NoError(t, CreatePlainTextSSO(cfg, imported).DumpToCacheDirectory())
			roundTripData, err := os.ReadFile(cacheFile)
			require.NoError(t, err)
			assert.JSONEq(t, string(data), string(roundTripData))
		})
	}
}

func TestSSOTokenCacheToleratesPartialRefreshMetadata(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := config.SharedConfig{SSOStartURL: "https://example.awsapps.com/start", SSORegion: "ap-southeast-2"}
	empty := ""
	token := securestorage.SSOToken{AccessToken: "access", Expiry: time.Now().Add(time.Hour), RefreshToken: &empty, ClientID: "client", ClientSecret: "secret"}
	require.NoError(t, CreatePlainTextSSO(cfg, &token).DumpToCacheDirectory())
	filename, err := getCacheFileName(cfg.SSOStartURL)
	require.NoError(t, err)
	cacheDir := filepath.Join(home, ".aws", "sso", "cache")
	data, err := os.ReadFile(filepath.Join(cacheDir, filename))
	require.NoError(t, err)
	assert.NotContains(t, string(data), "refreshToken")
	assert.NotContains(t, string(data), "clientSecret")

	// Files from other tools: one that is not JSON (sorted first), then registration expiries in other formats.
	// An unknown registration keeps the access token but drops refresh metadata no AWS tool could use.
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "0.json"), []byte("{"), 0600))
	require.NoError(t, os.Symlink(filepath.Join(cacheDir, "missing"), filepath.Join(cacheDir, "00-dangling.json")))
	// Unusable entries for the same start URL, also sorted before the usable one.
	for name, entry := range map[string]string{
		"00-empty.json":   `{"accessToken":"","expiresAt":"2099-01-01T00:00:00Z","startUrl":"https://example.awsapps.com/start"}`,
		"00-expired.json": `{"accessToken":"stale","expiresAt":"2000-01-01T00:00:00Z","startUrl":"https://example.awsapps.com/start"}`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, name), []byte(entry), 0600))
	}
	for registration, want := range map[string]string{"2099-01-01T00:00:00+0000": "2099-01-01T00:00:00Z", "": ""} {
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, filename), []byte(`{"accessToken":"cli-access","expiresAt":"`+
			time.Now().UTC().Add(time.Hour).Format(time.RFC3339)+`","startUrl":"https://example.awsapps.com/start","region":"ap-southeast-2",`+
			`"refreshToken":"cli-refresh","clientId":"client","clientSecret":"secret","registrationExpiresAt":"`+registration+`"}`), 0600))
		imported := GetValidSSOTokenFromPlaintextCache(cfg.SSOStartURL)
		require.NotNil(t, imported, registration)
		assert.Equal(t, "cli-access", imported.AccessToken)
		assert.Equal(t, want != "", imported.RefreshToken != nil, registration)
		exported := CreatePlainTextSSO(cfg, imported)
		assert.Equal(t, want, exported.RegistrationExpiresAt, registration)
		assert.Equal(t, want != "", exported.RefreshToken == "cli-refresh", registration)
	}
}
