package cfaws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/fwdcloudsec/granted/internal/build"
	"github.com/fwdcloudsec/granted/pkg/securestorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const ssoSessionConfig = `[sso-session work]
sso_start_url = https://example.awsapps.com/start
sso_region = ap-southeast-2

[profile sso]
sso_session = work
sso_account_id = 123456789012
sso_role_name = ReadOnly
region = ap-southeast-2

[profile role]
source_profile = sso
role_arn = arn:aws:iam::123456789012:role/Deploy

[profile role-with-session]
source_profile = sso
sso_session = work
role_arn = arn:aws:iam::123456789012:role/Deploy
`

// useFileKeyring isolates HOME and points secure storage at an encrypted file keyring in it.
func useFileKeyring(t *testing.T) string {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CF_KEYRING_FILE_PASSWORD", "test-password")
	configDir := filepath.Join(home, build.ConfigFolderName)
	require.NoError(t, os.MkdirAll(configDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "config"), []byte("[Keyring]\nBackend = 'file'\n"), 0600))
	return home
}

func loadProfile(t *testing.T, name string) *Profile {
	profiles, err := LoadProfiles()
	require.NoError(t, err)
	profile, err := profiles.LoadInitialisedProfile(context.Background(), name)
	require.NoError(t, err)
	return profile
}

func storeSSOToken(t *testing.T, key, accessToken string, refreshable bool) securestorage.SSOToken {
	token := securestorage.SSOToken{AccessToken: accessToken, Expiry: time.Now().UTC().Truncate(time.Second).Add(time.Hour), Region: "ap-southeast-2"}
	if refreshable {
		refresh := accessToken + "-refresh"
		token.RefreshToken, token.ClientID, token.ClientSecret = &refresh, "client", "secret"
		token.RegistrationExpiresAt = token.Expiry.Add(24 * time.Hour)
	}
	storage := securestorage.NewSecureSSOTokenStorage()
	storage.StoreSSOToken(key, token)
	return token
}

func readSSOCache(t *testing.T, home, key string) SSOPlainTextOut {
	filename, err := getCacheFileName(key)
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(home, ".aws", "sso", "cache", filename))
	require.NoError(t, err)
	var got SSOPlainTextOut
	require.NoError(t, json.Unmarshal(data, &got))
	return got
}

func TestExportSSOTokenSkipsNonSSOProfiles(t *testing.T) {
	home := useFileKeyring(t)
	writeSharedConfig(t, `[profile static]
aws_access_key_id = static-access
aws_secret_access_key = static-secret

[profile process]
credential_process = echo

[profile role]
source_profile = static
role_arn = arn:aws:iam::123456789012:role/ReadOnly

[sso-session work]
sso_start_url = https://example.awsapps.com/start
sso_region = ap-southeast-2

[profile static-with-session]
aws_access_key_id = static-access
aws_secret_access_key = static-secret
sso_session = work
`)
	for _, name := range []string{"static", "process", "role", "static-with-session"} {
		t.Run(name, func(t *testing.T) {
			profile := loadProfile(t, name)
			assert.Empty(t, profile.SSOScopes())
			exported, err := ExportAccessTokenToCache(context.Background(), profile)
			assert.NoError(t, err)
			assert.False(t, exported)
			assert.NoDirExists(t, filepath.Join(home, ".aws", "sso", "cache"))
		})
	}
	t.Run("SSO profile without a cached token", func(t *testing.T) {
		profile := &Profile{Name: "missing-token", ProfileType: "AWS_SSO", AWSConfig: config.SharedConfig{SSOStartURL: "https://example.awsapps.com/start"}}
		_, err := ExportAccessTokenToCache(context.Background(), profile)
		assert.ErrorContains(t, err, "no valid SSO token")
	})
}

func TestExportSSOTokenSkipsChainedRoles(t *testing.T) {
	home := useFileKeyring(t)
	writeSharedConfig(t, ssoSessionConfig)
	storeSSOToken(t, "https://example.awsapps.com/start", "chained-access", true)
	storeSSOToken(t, "https://example.awsapps.com/startwork", "chained-access", true)
	for _, name := range []string{"role", "role-with-session"} {
		exported, err := ExportAccessTokenToCache(context.Background(), loadProfile(t, name))
		assert.NoError(t, err, name)
		assert.False(t, exported, name)
		assert.NoDirExists(t, filepath.Join(home, ".aws", "sso", "cache"), name)
	}
}

func TestSSOLoginChoosesBetweenKeychainAndPlaintextTokens(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	older := func(p *SSOPlainTextOut) { p.ExpiresAt = time.Now().Add(30 * time.Minute).UTC().Format(time.RFC3339) }
	for _, tc := range []struct {
		name string
		// accessOnlyKeychain stores a keychain token without refresh metadata, as older Granted versions imported them.
		accessOnlyKeychain bool
		// rejectKeychain makes AWS reject the keychain token, as it does for a revoked session.
		rejectKeychain bool
		// edit adjusts a plaintext cache entry that expires a minute after the keychain token and can refresh.
		edit func(*SSOPlainTextOut)
		want string
	}{
		{name: "adopts a newer refreshable token, such as one the AWS CLI renewed", edit: func(*SSOPlainTextOut) {}, want: "plaintext-access"},
		{name: "adopts a refreshable token over an access-only one from an older version", accessOnlyKeychain: true, edit: older, want: "plaintext-access"},
		{name: "recovers on retry when AWS rejects the keychain token", rejectKeychain: true, edit: older, want: "plaintext-access"},
		{name: "keeps a fresher token over an older refreshable one", edit: older, want: "keychain-access"},
		{name: "keeps a refreshable token over a newer access-only one", edit: func(p *SSOPlainTextOut) {
			p.RefreshToken, p.ClientID, p.ClientSecret, p.RegistrationExpiresAt = "", "", "", ""
		}, want: "keychain-access"},
		{name: "keeps a refreshable token over a newer one with an expired registration", edit: func(p *SSOPlainTextOut) { p.RegistrationExpiresAt = past }, want: "keychain-access"},
		{name: "keeps a refreshable token over a newer one without a region", edit: func(p *SSOPlainTextOut) { p.Region = "" }, want: "keychain-access"},
		{name: "ignores a newer entry without an access token", edit: func(p *SSOPlainTextOut) { p.AccessToken = "" }, want: "keychain-access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := useFileKeyring(t)
			writeSharedConfig(t, ssoSessionConfig)
			sso := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				token := r.Header.Get("x-amz-sso_bearer_token")
				if tc.rejectKeychain && token == "keychain-access" {
					w.Header().Set("X-Amzn-Errortype", "UnauthorizedException")
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"message":"Session token not found or invalid"}`)
					return
				}
				assert.Equal(t, tc.want, token)
				fmt.Fprintf(w, `{"roleCredentials":{"accessKeyId":"sso-access","secretAccessKey":"sso-secret","sessionToken":"sso-session","expiration":%d}}`, time.Now().Add(time.Hour).UnixMilli())
			}))
			defer sso.Close()
			t.Setenv("AWS_ENDPOINT_URL_SSO", sso.URL)
			t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")
			t.Setenv("AWS_USE_FIPS_ENDPOINT", "false")
			t.Setenv("AWS_USE_DUALSTACK_ENDPOINT", "false")
			t.Setenv("AWS_DEFAULTS_MODE", "standard")
			profile := loadProfile(t, "sso")
			keychainToken := storeSSOToken(t, "https://example.awsapps.com/startwork", "keychain-access", !tc.accessOnlyKeychain)
			plaintextToken := keychainToken
			refresh := "plaintext-access-refresh"
			plaintextToken.AccessToken, plaintextToken.RefreshToken, plaintextToken.Expiry = "plaintext-access", &refresh, keychainToken.Expiry.Add(time.Minute)
			plaintextToken.ClientID, plaintextToken.ClientSecret, plaintextToken.RegistrationExpiresAt = "client", "secret", keychainToken.Expiry.Add(24*time.Hour)
			plaintext := CreatePlainTextSSO(profile.AWSConfig, &plaintextToken)
			tc.edit(plaintext)
			require.NoError(t, plaintext.DumpToCacheDirectory())
			if tc.rejectKeychain {
				_, err := profile.AssumeTerminal(context.Background(), ConfigOpts{Duration: time.Hour})
				require.Error(t, err)
			}
			creds, err := profile.AssumeTerminal(context.Background(), ConfigOpts{Duration: time.Hour})
			require.NoError(t, err)
			assert.Equal(t, "sso-access", creds.AccessKeyID)
			exported, err := ExportAccessTokenToCache(context.Background(), profile)
			require.NoError(t, err)
			assert.True(t, exported)
			got := readSSOCache(t, home, "work")
			assert.Equal(t, tc.want, got.AccessToken)
			assert.Equal(t, tc.want+"-refresh", got.RefreshToken)
		})
	}
}
