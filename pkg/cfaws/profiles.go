package cfaws

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/ssocreds"
	"github.com/common-fate/clio"
	"github.com/fwdcloudsec/granted/internal/build"
	"gopkg.in/ini.v1"
)

type ConfigOpts struct {
	UsingCredentialProcess     bool
	CredentialProcessAutoLogin bool
	Duration                   time.Duration
	Args                       []string
	ShouldRetryAssuming        *bool
	MFATokenCode               string
	DisableCache               bool
	SSOBrowserProfile          string
	UseDeviceCode              bool
	UseAuthorizationCode       bool
}

type Profile struct {
	// allows access to the raw values from the file
	RawConfig *ini.Section
	Name      string
	// the file that this profile is from
	File        string
	ProfileType string

	// ordered from root to direct parent profile
	Parents []*Profile
	// the original config, some values may be empty strings depending on the type or profile
	AWSConfig                      config.SharedConfig
	Initialised                    bool
	LoadingError                   error
	HasSecureStorageIAMCredentials bool
}

// Returns the SSORegion from either the session or the profile in that order
func (p *Profile) SSORegion() string {
	if p.AWSConfig.SSOSession != nil {
		return p.AWSConfig.SSOSession.SSORegion
	}
	return p.AWSConfig.SSORegion
}

// Returns the SSOStartURL from either the session or the profile in that order
func (p *Profile) SSOStartURL() string {
	if p.AWSConfig.SSOSession != nil {
		return p.AWSConfig.SSOSession.SSOStartURL
	}
	return p.AWSConfig.SSOStartURL
}

// Returns the SSOScopes from the profile. Currently, this looks up the non-standard
// 'granted_sso_registration_scopes' key on the profile.
//
// In future, we'll make this fully compatible with the 'sso_registration_scopes' config used
// in the native AWS CLI, i.e.
//
// [profile AWSAdministratorAccess-123456789012]
// sso_session = commonfate
// sso_account_id = 123456789012
// sso_role_name = AWSAdministratorAccess
// region = ap-southeast-2

// [sso-session commonfate]
// sso_start_url = https://example.awsapps.com/start
// sso_region = ap-southeast-2
// sso_registration_scopes = sso:account:access
//
// However, the AWS v2 Go SDK does not support reading 'sso_registration_scopes', so in order
// to support this we'll need to parse and lookup the `sso-session` entries in the config file separately.
func (p *Profile) SSOScopes() []string {
	if p.RawConfig == nil {
		return nil
	}
	scopeKey, err := p.RawConfig.GetKey("granted_sso_registration_scopes")
	if err != nil {
		return nil
	}
	scopeVal := scopeKey.Value()

	return strings.Split(scopeVal, ",")
}

var ErrProfileNotInitialised error = errors.New("profile not initialised")

var ErrProfileNotFound error = errors.New("profile not found")

type Profiles struct {
	// alphabetically sorted after first load
	ProfileNames []string
	profiles     map[string]*Profile
}

func (p *Profiles) HasProfile(profile string) bool {
	_, ok := p.profiles[profile]
	return ok
}

// SSOBrowserProfile returns the browser profile for this profile's IAM Identity Center
// login, from the 'granted_sso_browser_profile' key on the profile or, failing that,
// on its sso-session. Giving each sso-session its own browser profile keeps the
// logins apart when the sessions sign in as different users of the same start URL.
func (p *Profile) SSOBrowserProfile() string {
	if v := p.CustomGrantedProperty("sso_browser_profile"); v != "" {
		return v
	}
	if p.AWSConfig.SSOSessionName == "" || p.File == "" {
		return ""
	}
	f, err := FileLoader{FilePath: p.File}.Load()
	if err != nil {
		clio.Debugf("reading sso-session %s from %s: %s", p.AWSConfig.SSOSessionName, p.File, err)
		return ""
	}
	section, err := f.GetSection("sso-session " + p.AWSConfig.SSOSessionName)
	if err != nil {
		return ""
	}
	return section.Key("granted_sso_browser_profile").String()
}

// if the profile has a "granted_${name}" key, the value is returned. else an empty string
func (p *Profile) CustomGrantedProperty(name string) string {
	// rawConfig can be nil when all the required parameters are passed as arguments
	// like assume --sso --sso_start-url ...
	if p.RawConfig == nil {
		return ""
	}

	key, err := p.RawConfig.GetKey(fmt.Sprintf("granted_%s", name))
	if err != nil {
		return ""
	}
	return key.Value()
}
func (p *Profiles) Profile(profile string) (*Profile, error) {
	if c, ok := p.profiles[profile]; ok {
		return c, nil
	}
	return nil, ErrProfileNotFound
}

// sourceIsLoginProfile reports whether the named profile is an `aws login` profile.
// It inspects the raw config because the source may not be initialised yet.
func (p *Profiles) sourceIsLoginProfile(name string) bool {
	src, ok := p.profiles[name]
	if !ok || src.RawConfig == nil {
		return false
	}
	return src.RawConfig.HasKey("login_session") || src.RawConfig.HasKey(GrantedLoginSessionKey)
}

// sharedConfigFromRawSection builds the subset of config.SharedConfig that Granted's
// own role chaining uses, directly from a raw [profile] section. It is only used when
// the SDK refuses to parse a role profile whose source_profile is an `aws login` profile.
func sharedConfigFromRawSection(name string, section *ini.Section) (config.SharedConfig, error) {
	if section == nil {
		return config.SharedConfig{}, fmt.Errorf("profile %s has no raw config", name)
	}
	value := func(key string) string {
		if !section.HasKey(key) {
			return ""
		}
		return strings.TrimSpace(section.Key(key).Value())
	}
	cfg := config.SharedConfig{
		Profile:           name,
		RoleARN:           value("role_arn"),
		SourceProfileName: value("source_profile"),
		Region:            value("region"),
		MFASerial:         value("mfa_serial"),
		ExternalID:        value("external_id"),
		RoleSessionName:   value("role_session_name"),
	}
	if v := value("duration_seconds"); v != "" {
		seconds, err := section.Key("duration_seconds").Int()
		if err != nil {
			return config.SharedConfig{}, fmt.Errorf("profile %s: invalid duration_seconds %q: %w", name, v, err)
		}
		d := time.Duration(seconds) * time.Second
		cfg.RoleDurationSeconds = &d
	}
	return cfg, nil
}

type ConfigFileLoader interface {
	Load() (*ini.File, error)
	Path() string
}

type FileLoader struct {
	FilePath string
}

func (f FileLoader) Path() string {
	return f.FilePath
}
func (f FileLoader) Load() (*ini.File, error) {
	configFile, err := ini.LoadSources(ini.LoadOptions{
		AllowNonUniqueSections:  false,
		SkipUnrecognizableLines: false,
		AllowNestedValues:       true,
	}, f.FilePath)
	if err != nil {
		if os.IsNotExist(err) {
			return ini.Empty(), nil
		}
		return nil, err
	}
	return configFile, nil
}

// GetAWSConfigPath will return default AWS config file path unless $AWS_CONFIG_FILE
// environment variable is set
func GetAWSConfigPath() string {
	file := os.Getenv("AWS_CONFIG_FILE")
	if file != "" {
		clio.Debugf("using aws config filepath: %s", file)
		return file
	}

	return config.DefaultSharedConfigFilename()
}

// GetAWSCredentialsPath will return default AWS shared credential file path unless $AWS_SHARED_CREDENTIALS_FILE
// environment variable is set
func GetAWSCredentialsPath() string {
	file := os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if file != "" {
		clio.Debugf("using aws credential filepath: %s", file)
		return file
	}

	return config.DefaultSharedCredentialsFilename()
}

// LoadProfiles will load aws config files from $AWS_CONFIG_FILE, $AWS_SHARED_CREDENTIALS_FILE environment variables
// or defaults to ~/.aws/config and ~/.aws/credentials
func LoadProfiles() (*Profiles, error) {
	return loadProfiles(FileLoader{
		FilePath: GetAWSConfigPath(),
	}, FileLoader{
		FilePath: GetAWSCredentialsPath(),
	})
}

func loadProfiles(configFileLoader, credentialsFileLoader ConfigFileLoader) (*Profiles, error) {
	p := Profiles{profiles: make(map[string]*Profile)}

	err := p.loadConfigFile(configFileLoader)
	if err != nil {
		return nil, err
	}

	err = p.loadCredentialsFile(credentialsFileLoader)
	if err != nil {
		return nil, err
	}
	sort.Strings(p.ProfileNames)
	return &p, nil
}

// Note, this function doesn't handle the condition when there are same accountId & role in different regions.
func LoadProfileByAccountIdAndRole(accountId string, role string) (*Profile, error) {

	profiles, err := LoadProfiles()
	if err != nil {
		return nil, err
	}

	for _, p := range profiles.profiles {
		if p.RawConfig != nil {

			g_accountId, err := p.RawConfig.GetKey("granted_sso_account_id")
			if err != nil {
				continue
			}

			if g_accountId.Value() != accountId {
				continue
			}

			g_roleName, err := p.RawConfig.GetKey("granted_sso_role_name")
			if err != nil {
				continue
			}

			if accountId == g_accountId.Value() && role == g_roleName.Value() {

				p, err := profiles.LoadInitialisedProfile(context.TODO(), p.Name)
				if err != nil {
					return nil, err
				}

				return p, nil
			}
		}
	}

	return nil, err
}

// .aws/config files are structured as follows,
//
// [profile cf-dev]
// sso_region=ap-southeast-2
// ...
// [profile cf-prod]
// sso_region=ap-southeast-2
// ...
func (p *Profiles) loadConfigFile(loader ConfigFileLoader) error {

	configFile, err := loader.Load()
	if err != nil {
		return err
	}

	// Iterate through the config sections
	for _, section := range configFile.Sections() {
		// the ini package adds an extra section called DEFAULT, but this is different to the AWS standard of 'default' so we ignore it an only look at 'default'
		if section.Name() != "DEFAULT" {
			// Check if the section is prefixed with 'profile ' and that the profile has a name
			if ((strings.HasPrefix(section.Name(), "profile ") && len(section.Name()) > 8) || section.Name() == "default") && IsLegalProfileName(strings.TrimPrefix(section.Name(), "profile ")) {
				name := strings.TrimPrefix(section.Name(), "profile ")
				sectionPtr := section
				profile := &Profile{RawConfig: sectionPtr, Name: name, File: loader.Path()}
				p.ProfileNames = append(p.ProfileNames, name)
				p.profiles[name] = profile
			}
		}
	}
	return nil
}

// .aws/configuration files are structured as follows,
//
// [cf-dev]
// aws_access_key_id = xxxxxx
// aws_secret_access_key = xxxxxx
// ...
// [cf-prod]
// aws_access_key_id = xxxxxx
// aws_secret_access_key = xxxxxx
// ...
func (p *Profiles) loadCredentialsFile(loader ConfigFileLoader) error {
	// fetch parsed credentials file
	credentialsFile, err := loader.Load()
	if err != nil {
		return err
	}
	for _, section := range credentialsFile.Sections() {
		// the ini package adds an extra section called DEFAULT, but this is different to the AWS standard of 'default' so we ignore it and only look at 'default'
		if section.Name() != "DEFAULT" {
			// We only care about the non default sections for the credentials file (no profile prefix either)
			if section.Name() != "default" && IsLegalProfileName(section.Name()) {
				// check for a duplicate profile in the map and skip if present (config file should take precedence)
				_, exists := p.profiles[section.Name()]
				if exists {
					clio.Debugf("skipping profile with name %s - profile already defined in config", section.Name())
					continue
				}
				p.ProfileNames = append(p.ProfileNames, section.Name())
				p.profiles[section.Name()] = &Profile{RawConfig: section, Name: section.Name(), File: loader.Path()}
			}
		}
	}
	return nil
}

// Helper function which returns true if provided profile name string does not contain illegal characters
func IsLegalProfileName(name string) bool {
	illegalProfileNameCharacters := regexp.MustCompile(`[\\[\];'" ]`)
	illegalChars := `\][;'"` // These characters break the config file format and are not allowed for profile names
	if illegalProfileNameCharacters.MatchString(name) {
		clio.Warnf("The profile %s cannot be loaded because the name contains one or more of these characters '%s'", name, illegalChars)
		clio.Infof("Try renaming the profile to '%s'", illegalProfileNameCharacters.ReplaceAllString(name, "-"))
		return false
	}
	return true
}

// InitialiseProfilesTree will initialise all profiles
// this means that the profile parent relations are walked and the profile type is determined
// use this if you need to know the type of every profile in the config
// for large configuations, this may be expensive
func (p *Profiles) InitialiseProfilesTree(ctx context.Context) {
	for _, v := range p.profiles {
		_ = v.init(ctx, p, 0)
	}
}

// LoadInitialisedProfile returns an initialised profile by name
// this means that all the parents have been loaded and the profile type is defined
func (p *Profiles) LoadInitialisedProfile(ctx context.Context, profile string) (*Profile, error) {
	pr, err := p.Profile(profile)
	if err != nil {
		return nil, err
	}

	// For config that has 'granted' prefix we need to convert this to AWS config fields
	// aws configuration
	if hasGrantedSSOKey(pr.RawConfig) {
		awsConfig, err := ParseGrantedSSOProfile(ctx, pr)
		if err != nil {
			return nil, err
		}
		pr.AWSConfig = *awsConfig
		pr.Initialised = true

		as := assumers
		for _, a := range as {
			if a.ProfileMatchesType(pr.RawConfig, pr.AWSConfig) {
				pr.ProfileType = a.Type()
				break
			} else {
				pr.ProfileType = "AWS_SSO"
			}
		}

		return pr, nil
	} else if !pr.RawConfig.HasKey(GrantedLoginSessionKey) {
		// A Granted-managed aws login profile also points credential_process at Granted,
		// but it is not an imported IAM user; it is initialised by the default flow below.
		for _, v := range pr.RawConfig.Keys() {
			if v.Name() == "credential_process" && strings.HasPrefix(v.Value(), build.GrantedBinaryName()) {
				awsConfig, err := config.LoadSharedConfigProfile(ctx, pr.Name, func(lsco *config.LoadSharedConfigOptions) { lsco.ConfigFiles = []string{pr.File} })
				if err != nil {
					return nil, err
				}

				pr.AWSConfig = awsConfig
				pr.AWSConfig.CredentialProcess = ""
				pr.Initialised = true
				pr.ProfileType = "AWS_IAM"
				pr.HasSecureStorageIAMCredentials = true
				return pr, nil
			}
		}
	}

	// default initializaton flow
	err = pr.init(ctx, p, 0)
	if err != nil {
		return nil, err
	}
	return pr, nil
}

// Initialize profile's AWS config by fetching credentials from plain-text-SSO-token
// located at default cache directory.
func (p *Profile) InitWithPlainTextSSOToken(ctx context.Context, awsCred aws.Credentials) error {
	p.Initialised = true
	p.ProfileType = "AWS_SSO"

	cfg, err := config.LoadSharedConfigProfile(ctx, p.Name, func(lsco *config.LoadSharedConfigOptions) { lsco.ConfigFiles = []string{p.File} })
	if err != nil {
		return err
	}

	p.AWSConfig = cfg
	p.AWSConfig.Credentials.SessionToken = awsCred.SessionToken
	p.AWSConfig.Credentials.AccessKeyID = awsCred.AccessKeyID
	p.AWSConfig.Credentials.SecretAccessKey = awsCred.SecretAccessKey
	p.AWSConfig.Credentials.Expires = awsCred.Expires

	return nil
}

// Make sure credentials are available and valid.
func (p *Profile) LoadPlainTextSSOToken(ctx context.Context, profile string) (aws.Credentials, error) {
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithSharedConfigProfile(profile),
	)
	if err != nil {
		return aws.Credentials{}, err
	}

	// Will return err if there is no SSO session or it has expired.
	// So, returning empty aws.Credentials instead of err here.
	awsConfig, err := cfg.Credentials.Retrieve((ctx))
	if err != nil {
		// If no cache file is not found then.
		if errors.Is(err, syscall.ENOENT) {
			return aws.Credentials{}, nil
		}

		// if the token has expired or invalid then
		if _, ok := err.(*ssocreds.InvalidTokenError); ok {
			return aws.Credentials{}, nil
		}

		return aws.Credentials{}, err
	}

	return awsConfig, nil
}

func (p *Profile) init(ctx context.Context, profiles *Profiles, depth int) error {
	if !p.Initialised {
		// Ensures this recursive call does not exceed a maximum depth
		// potentially triggered by bad config files with cycles in source_profile
		// In simple cases this seems to be picked up by the AWS sdk before the profiles are initialised which would log a debug message instead
		p.Initialised = true

		cfg, err := config.LoadSharedConfigProfile(ctx, p.Name, func(lsco *config.LoadSharedConfigOptions) { lsco.ConfigFiles = []string{p.File} })
		if err != nil {
			// The SDK refuses an `aws login` profile as a source_profile because its
			// hasCredentials() check does not know about login_session (see
			// https://github.com/aws/aws-sdk-go-v2/issues/3446). Granted chains roles
			// itself, so rebuild the fields it needs from the raw section instead.
			// TODO: remove this fallback once the SDK accepts login_session sources.
			var roleErr config.SharedConfigAssumeRoleError
			if errors.As(err, &roleErr) && roleErr.Err == nil && profiles.sourceIsLoginProfile(roleErr.Profile) {
				clio.Debugw("source_profile is an aws login profile, loading role profile from raw config", "profile", p.Name, "source", roleErr.Profile)
				cfg, err = sharedConfigFromRawSection(p.Name, p.RawConfig)
			}
		}
		if err != nil {
			return err
		}

		p.AWSConfig = cfg

		if depth < 10 {
			if p.AWSConfig.SourceProfileName == "" {
				as := assumers
				for _, a := range as {
					if a.ProfileMatchesType(p.RawConfig, p.AWSConfig) {
						p.ProfileType = a.Type()
						break
					}
				}
			} else {
				sourceProfile, ok := profiles.profiles[p.AWSConfig.SourceProfileName]
				if ok {
					p.LoadingError = sourceProfile.init(ctx, profiles, depth+1)
					if p.LoadingError != nil {
						return p.LoadingError
					}
					p.ProfileType = sourceProfile.ProfileType
					p.Parents = append(sourceProfile.Parents, sourceProfile)
				} else {
					p.LoadingError = fmt.Errorf("failed to load a source-profile for profile: %s . You should fix the issue with the source profile before you can assume this profile", p.Name)
					return p.LoadingError
				}
			}
		} else {
			p.LoadingError = fmt.Errorf("maximum source profile depth exceeded for profile %s\nthis indicates that you have a cyclic reference in your aws profiles.[profile dev]\nregion = ap-southeast-2\nsource_profile = prod\n\n[profile prod]\nregion = ap-southeast-2\nsource_profile = dev", p.Name)
			return p.LoadingError
		}
	}
	return nil
}

// Region will attempt to load the region on this profile, if it is not set,
// attempt to load the parent if it exists
// else attempts to use the sso-region
// else attempts to load the default config
// returns a region, and bool = true if the default region was used
func (p *Profile) Region(ctx context.Context) (string, error) {
	if !p.Initialised {
		return "", ErrProfileNotInitialised
	}

	if p.AWSConfig.Region != "" {
		return p.AWSConfig.Region, nil
	}
	if len(p.Parents) > 0 {
		// return the region of the direct parent
		return p.Parents[len(p.Parents)-1].Region(ctx)
	}
	if p.SSORegion() != "" {
		return p.SSORegion(), nil
	}
	// if no region set, and no parent, and no sso region return the default region
	defaultCfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return "", err
	}
	region := defaultCfg.Region
	if region == "" {
		return "", fmt.Errorf("region not set on profile %s, could not load a default AWS_REGION. Either set a default region `aws configure set default.region us-west-2` or add a region to your profile", p.Name)
	}
	return region, nil
}

func (c *Profile) AssumeConsole(ctx context.Context, configOpts ConfigOpts) (aws.Credentials, error) {
	return AssumerFromType(c.ProfileType).AssumeConsole(ctx, c, configOpts)
}

func (c *Profile) AssumeTerminal(ctx context.Context, configOpts ConfigOpts) (aws.Credentials, error) {

	return AssumerFromType(c.ProfileType).AssumeTerminal(ctx, c, configOpts)
}
