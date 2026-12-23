package cfaws

import (
	"testing"

	"gopkg.in/ini.v1"
)

func TestValidateCredentialProcess(t *testing.T) {
	tests := []struct {
		name        string
		arg         string
		profileName string
		wantErr     string
	}{
		{
			name:        "valid argument with correct profile name",
			arg:         "  granted credential-process   --profile develop",
			profileName: "develop",
		},
		{
			name:        "valid argument with incorrect profile name",
			arg:         "granted credential-process --profile abc",
			profileName: "develop",
			wantErr:     "unmatched profile names. The profile name 'abc' provided to 'granted credential-process' does not match AWS profile name 'develop'",
		},
		{
			name:        "invalid argument",
			arg:         "aws-sso-util --profile abc",
			profileName: "apple",
			wantErr:     "unable to parse 'credential_process'. Looks like your credential_process isn't configured correctly. \n You need to add 'granted credential-process --profile <profile-name>'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			err := validateCredentialProcess(tt.arg, tt.profileName)
			if err != nil {
				if err.Error() != tt.wantErr {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestHasGrantedSSOKey(t *testing.T) {
	tests := []struct {
		name string
		keys []string
		want bool
	}{
		{name: "granted sso profile", keys: []string{"granted_sso_account_id", "granted_sso_role_name"}, want: true},
		{name: "only start url", keys: []string{"granted_sso_start_url"}, want: true},
		{name: "browser profile on a plain sso profile", keys: []string{"sso_account_id", "granted_sso_browser_profile"}, want: false},
		{name: "registration scopes on a plain sso profile", keys: []string{"sso_account_id", "granted_sso_registration_scopes"}, want: false},
		{name: "no granted keys", keys: []string{"region"}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			section := ini.Empty().Section("profile test")
			for _, k := range tt.keys {
				section.Key(k).SetValue("x")
			}
			if got := hasGrantedSSOKey(section); got != tt.want {
				t.Fatalf("hasGrantedSSOKey() = %v, want %v", got, tt.want)
			}
		})
	}
}
