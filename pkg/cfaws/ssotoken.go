package cfaws

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/fwdcloudsec/granted/pkg/securestorage"
)

type SSOPlainTextOut struct {
	AccessToken    string `json:"accessToken"`
	ExpiresAt      string `json:"expiresAt"`
	SSOSessionName string `json:"ssoSessionName"`
	StartUrl       string `json:"startUrl"`
	Region         string `json:"region"`
}

// CreatePlainTextSSO is currently unused. In a future version of the Granted CLI,
// we'll allow users to export a plaintext token from their keychain for compatibility
// purposes with other AWS tools.
func CreatePlainTextSSO(awsConfig config.SharedConfig, token *securestorage.SSOToken) *SSOPlainTextOut {
	ssoRegion := awsConfig.SSORegion
	if ssoRegion == "" && awsConfig.SSOSession != nil {
		ssoRegion = awsConfig.SSOSession.SSORegion
	}

	ssoStartURL := awsConfig.SSOStartURL
	if ssoStartURL == "" && awsConfig.SSOSession != nil {
		ssoStartURL = awsConfig.SSOSession.SSOStartURL
	}

	return &SSOPlainTextOut{
		AccessToken:    token.AccessToken,
		ExpiresAt:      token.Expiry.Format(time.RFC3339),
		Region:         ssoRegion,
		SSOSessionName: awsConfig.SSOSessionName,
		StartUrl:       ssoStartURL,
	}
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

// ReadPlaintextSsoCreds finds a token that the AWS CLI cached in ~/.aws/sso/cache.
//
// The AWS CLI names each cache file after the SHA-1 of the sso-session name, or of
// the start URL for a profile without an sso-session. When ssoSessionName is set,
// only that session's file is read. Several sessions can share one start URL, for
// example two users of the same IAM Identity Center instance, and matching on the
// start URL alone would hand one session the other's token.
func ReadPlaintextSsoCreds(startUrl, ssoSessionName string) (SSOPlainTextOut, error) {
	path, err := GetDefaultCacheLocation()
	if err != nil {
		return SSOPlainTextOut{}, err
	}

	if ssoSessionName != "" {
		return readCacheFileForSession(path, startUrl, ssoSessionName)
	}

	// Without an sso-session, scan the cache for a file with a matching start URL.
	// now open the folder
	f, err := os.Open(path)
	if err != nil {
		return SSOPlainTextOut{}, err
	}
	// now read the folder
	files, err := f.Readdir(-1)
	if err != nil {
		return SSOPlainTextOut{}, err
	}
	// close the folder
	defer func() { _ = f.Close() }()
	for _, file := range files {
		// check if the file is a json file
		if filepath.Ext(file.Name()) == ".json" {
			// open the file
			f, err := os.Open(filepath.Join(path, file.Name()))
			if err != nil {
				return SSOPlainTextOut{}, err
			}
			// read the file
			data, err := io.ReadAll(f)
			if err != nil {
				return SSOPlainTextOut{}, err
			}

			// if file doesn't start with botocore
			if !strings.HasPrefix(file.Name(), "botocore") {
				// close the file
				defer func() { _ = f.Close() }()
				// unmarshal the json
				var sso SSOPlainTextOut
				err = json.Unmarshal(data, &sso)
				if err != nil {
					return SSOPlainTextOut{}, err
				}
				// check if the startUrl matches
				if sso.StartUrl == startUrl {
					return sso, nil
				}
			}
		}
	}
	return SSOPlainTextOut{}, fmt.Errorf("no valid sso token found")
}

func readCacheFileForSession(dir, startUrl, ssoSessionName string) (SSOPlainTextOut, error) {
	name, err := getCacheFileName(ssoSessionName)
	if err != nil {
		return SSOPlainTextOut{}, err
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return SSOPlainTextOut{}, err
	}
	var sso SSOPlainTextOut
	if err := json.Unmarshal(data, &sso); err != nil {
		return SSOPlainTextOut{}, err
	}
	if sso.StartUrl != startUrl {
		return SSOPlainTextOut{}, fmt.Errorf("cached token for sso-session %q is for %s, not %s", ssoSessionName, sso.StartUrl, startUrl)
	}
	return sso, nil
}

// GetValidSSOTokenFromPlaintextCache returns an unexpired token from ~/.aws/sso/cache,
// or nil. Pass the profile's sso-session name, or "" for a profile without one.
func GetValidSSOTokenFromPlaintextCache(startUrl, ssoSessionName string) *securestorage.SSOToken {
	if SsoCredsAreInConfigCache() {
		creds, err := ReadPlaintextSsoCreds(startUrl, ssoSessionName)
		if err != nil {
			return nil
		}
		var ssoPlaintextOutput securestorage.SSOToken
		ssoPlaintextOutput.AccessToken = creds.AccessToken

		// from iso string to time.Time
		ssoPlaintextOutput.Expiry, err = time.Parse(time.RFC3339, creds.ExpiresAt)
		if err != nil {
			return nil
		}
		// if it's expired return nil
		if ssoPlaintextOutput.Expiry.Before(time.Now()) {
			return nil
		}

		return &ssoPlaintextOutput
	}
	return nil
}
