package cfaws

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSSOBrowserProfile(t *testing.T) {
	const sharedConfig = `[profile with-key]
sso_session = admin
granted_sso_browser_profile = from-profile

[profile from-session]
sso_session = admin

[profile session-without-key]
sso_session = user

[profile no-session]
sso_start_url = https://example.awsapps.com/start

[sso-session admin]
sso_start_url = https://example.awsapps.com/start
granted_sso_browser_profile = from-session

[sso-session user]
sso_start_url = https://example.awsapps.com/start
`
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(sharedConfig), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := FileLoader{FilePath: path}.Load()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		profile string
		session string
		want    string
	}{
		{profile: "with-key", session: "admin", want: "from-profile"},
		{profile: "from-session", session: "admin", want: "from-session"},
		{profile: "session-without-key", session: "user", want: ""},
		{profile: "no-session", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.profile, func(t *testing.T) {
			p := &Profile{RawConfig: file.Section("profile " + tt.profile), Name: tt.profile, File: path}
			p.AWSConfig.SSOSessionName = tt.session

			if got := p.SSOBrowserProfile(); got != tt.want {
				t.Fatalf("SSOBrowserProfile() = %q, want %q", got, tt.want)
			}
		})
	}
}
