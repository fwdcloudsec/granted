package cfaws

import (
	"context"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/common-fate/clio"
	gconfig "github.com/fwdcloudsec/granted/pkg/config"
	"github.com/fwdcloudsec/granted/pkg/securestorage"
	"gopkg.in/ini.v1"
)

// ExportCredsToProfile will write assumed credentials to ~/.aws/credentials with a specified profile name header
func ExportCredsToProfile(profileName string, creds aws.Credentials, applySuffix bool) error {
	// fetch the parsed cred file
	credPath := GetAWSCredentialsPath()

	// create it if it doesn't exist
	if _, err := os.Stat(credPath); os.IsNotExist(err) {

		f, err := os.Create(credPath)
		if err != nil {
			return err
		}
		err = f.Close()
		if err != nil {
			return err
		}
		clio.Infof("An AWS credentials file was not found at %s so it has been created", credPath)

	}

	credentialsFile, err := ini.LoadSources(ini.LoadOptions{
		AllowNonUniqueSections:  false,
		SkipUnrecognizableLines: false,
		AllowNestedValues:       true,
	}, credPath)
	if err != nil {
		return err
	}

	if applySuffix {
		cfg, err := gconfig.Load()
		if err != nil {
			return err
		}

		if cfg.ExportCredentialSuffix != nil && *cfg.ExportCredentialSuffix != "" {
			profileName = profileName + "-" + *cfg.ExportCredentialSuffix
		}
	}

	credentialsFile.DeleteSection(profileName)
	section, err := credentialsFile.NewSection(profileName)
	if err != nil {
		return err
	}
	// put the creds into options
	err = section.ReflectFrom(&struct {
		AWSAccessKeyID     string `ini:"aws_access_key_id"`
		AWSSecretAccessKey string `ini:"aws_secret_access_key"`
		AWSSessionToken    string `ini:"aws_session_token,omitempty"`
	}{
		AWSAccessKeyID:     creds.AccessKeyID,
		AWSSecretAccessKey: creds.SecretAccessKey,
		AWSSessionToken:    creds.SessionToken,
	})
	if err != nil {
		return err
	}
	return credentialsFile.SaveTo(credPath)
}

// ExportAccessTokenToCache exports the profile's SSO token to ~/.aws/sso/cache. It reports false
// for profiles that do not sign in with SSO themselves, including roles chained through source_profile.
func ExportAccessTokenToCache(ctx context.Context, profile *Profile) (bool, error) {
	if len(profile.Parents) > 0 || profile.ProfileType != (&AwsSsoAssumer{}).Type() {
		return false, nil
	}
	storage := securestorage.NewSecureSSOTokenStorage()
	cachedToken := storage.GetValidSSOToken(ctx, profile.SSOStartURL()+profile.AWSConfig.SSOSessionName)
	if cachedToken == nil {
		return false, fmt.Errorf("no valid SSO token to export for profile %q", profile.Name)
	}
	if err := CreatePlainTextSSO(profile.AWSConfig, cachedToken).DumpToCacheDirectory(); err != nil {
		return false, err
	}
	return true, nil
}
