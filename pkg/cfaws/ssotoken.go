package cfaws

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/fwdcloudsec/granted/pkg/securestorage"
)

type SSOPlainTextOut struct {
	AccessToken           string `json:"accessToken"`
	ExpiresAt             string `json:"expiresAt"`
	SSOSessionName        string `json:"ssoSessionName"`
	StartUrl              string `json:"startUrl"`
	Region                string `json:"region"`
	RefreshToken          string `json:"refreshToken,omitempty"`
	ClientID              string `json:"clientId,omitempty"`
	ClientSecret          string `json:"clientSecret,omitempty"`
	RegistrationExpiresAt string `json:"registrationExpiresAt,omitempty"`
}

// CreatePlainTextSSO preserves the token fields AWS tools need for automatic refresh.
func CreatePlainTextSSO(awsConfig config.SharedConfig, token *securestorage.SSOToken) *SSOPlainTextOut {
	ssoRegion := awsConfig.SSORegion
	if ssoRegion == "" && awsConfig.SSOSession != nil {
		ssoRegion = awsConfig.SSOSession.SSORegion
	}

	ssoStartURL := awsConfig.SSOStartURL
	if ssoStartURL == "" && awsConfig.SSOSession != nil {
		ssoStartURL = awsConfig.SSOSession.SSOStartURL
	}

	out := &SSOPlainTextOut{
		AccessToken:    token.AccessToken,
		ExpiresAt:      token.Expiry.UTC().Format(time.RFC3339),
		Region:         ssoRegion,
		SSOSessionName: awsConfig.SSOSessionName,
		StartUrl:       ssoStartURL,
	}
	// AWS tools attempt a refresh whenever refreshToken is present, so only write a complete, current registration.
	if canRefresh(token) {
		out.RefreshToken, out.ClientID, out.ClientSecret = *token.RefreshToken, token.ClientID, token.ClientSecret
		out.RegistrationExpiresAt = token.RegistrationExpiresAt.UTC().Format(time.RFC3339)
	}
	return out
}

// canRefresh reports whether the token carries everything botocore, the Go SDK and Granted need to renew it.
func canRefresh(token *securestorage.SSOToken) bool {
	return token.RefreshToken != nil && *token.RefreshToken != "" && token.ClientID != "" && token.ClientSecret != "" &&
		token.Region != "" && token.RegistrationExpiresAt.After(time.Now())
}

// parseRegistrationExpiry accepts the offsets botocore writes or tolerates ("Z", "+00:00", "+0000"),
// and returns the zero time for anything else so the access token stays usable.
func parseRegistrationExpiry(value string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700"} {
		if t, err := time.Parse(layout, value); err == nil {
			return t
		}
	}
	return time.Time{}
}

func (s *SSOPlainTextOut) DumpToCacheDirectory() error {
	jsonOut, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("unable to parse token to json with err %s", err)
	}

	// AWS uses the session name if present, else use startUrl
	key := s.SSOSessionName
	if key == "" {
		key = s.StartUrl
	}

	err = dumpTokenFile(jsonOut, key)
	if err != nil {
		return err
	}

	return nil
}

func getCacheFileName(key string) (string, error) {
	hash := sha1.New()
	_, err := hash.Write([]byte(key))
	if err != nil {
		return "", err
	}
	return strings.ToLower(hex.EncodeToString(hash.Sum(nil))) + ".json", nil
}

// Write SSO token as JSON output to default cache location.
func dumpTokenFile(jsonToken []byte, key string) error {
	key, err := getCacheFileName(key)
	if err != nil {
		return err
	}

	path, err := GetDefaultCacheLocation()
	if err != nil {
		return err
	}

	if _, err := os.Stat(path); os.IsNotExist(err) {
		err := os.MkdirAll(path, 0700)
		if err != nil {
			return fmt.Errorf("unable to create sso cache directory with err: %s", err)
		}
	}

	err = os.WriteFile(filepath.Join(path, key), jsonToken, 0600)
	if err != nil {
		return err
	}

	return nil
}

// Find the ~/.aws/sso/cache absolute path based on OS.
func GetDefaultCacheLocation() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	cachePath := filepath.Join(h, ".aws", "sso", "cache")
	return cachePath, nil
}

// check if a valid ~/.aws/sso/cache file exists
func SsoCredsAreInConfigCache() bool {
	path, err := GetDefaultCacheLocation()
	if err != nil {
		return false
	}
	// now open the folder
	f, err := os.Open(path)
	if err != nil {
		return false
	}

	// close the folder
	defer func() { _ = f.Close() }()
	return true
}

func ReadPlaintextSsoCreds(startUrl string) (SSOPlainTextOut, error) {

	/**

	The path will like this so we'll want to open the folder then scan over json files.

	~/.aws/sso/cache
	+└── a092ca4eExample27b5add8ec31d9b.json
	+└── a092ca4eExample27b5add8ec31d9b.json

	*/

	path, err := GetDefaultCacheLocation()
	if err != nil {
		return SSOPlainTextOut{}, err
	}
	files, err := os.ReadDir(path)
	if err != nil {
		return SSOPlainTextOut{}, err
	}
	for _, file := range files {
		if filepath.Ext(file.Name()) != ".json" || strings.HasPrefix(file.Name(), "botocore") {
			continue
		}
		// Other tools share this cache, so one file Granted cannot read or parse must not hide the rest.
		data, err := os.ReadFile(filepath.Join(path, file.Name()))
		if err != nil {
			continue
		}
		var sso SSOPlainTextOut
		if json.Unmarshal(data, &sso) != nil {
			continue
		}
		// Skip expired or empty entries too, so they cannot hide a usable one for the same start URL.
		expiresAt, err := time.Parse(time.RFC3339, sso.ExpiresAt)
		if sso.StartUrl == startUrl && sso.AccessToken != "" && err == nil && expiresAt.After(time.Now()) {
			return sso, nil
		}
	}
	return SSOPlainTextOut{}, fmt.Errorf("no valid sso token found")
}

func GetValidSSOTokenFromPlaintextCache(startUrl string) *securestorage.SSOToken {
	if SsoCredsAreInConfigCache() {
		creds, err := ReadPlaintextSsoCreds(startUrl)
		if err != nil {
			return nil
		}
		ssoPlaintextOutput := securestorage.SSOToken{
			AccessToken:           creds.AccessToken,
			Region:                creds.Region,
			RefreshToken:          &creds.RefreshToken,
			ClientID:              creds.ClientID,
			ClientSecret:          creds.ClientSecret,
			RegistrationExpiresAt: parseRegistrationExpiry(creds.RegistrationExpiresAt),
		}
		// Keep refresh metadata only when it is complete and current, so Granted never attempts a refresh that cannot work.
		if !canRefresh(&ssoPlaintextOutput) {
			ssoPlaintextOutput.RefreshToken, ssoPlaintextOutput.ClientID, ssoPlaintextOutput.ClientSecret = nil, "", ""
			ssoPlaintextOutput.RegistrationExpiresAt = time.Time{}
		}
		// ReadPlaintextSsoCreds only returns entries whose expiry parses and is in the future.
		ssoPlaintextOutput.Expiry, _ = time.Parse(time.RFC3339, creds.ExpiresAt)
		return &ssoPlaintextOutput
	}
	return nil
}
