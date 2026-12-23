package idclogin

import (
	"runtime"
	"testing"

	"github.com/fwdcloudsec/granted/pkg/browser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLauncherForPath(t *testing.T) {
	const url = "https://example.awsapps.com/start/#/device?user_code=ABCD-EFGH"

	// 'open' on macOS, 'xdg-open' on Linux.
	open := browser.OpenCommand(runtime.GOOS)

	tests := []struct {
		name    string
		path    string
		profile string
		want    []string
	}{
		{
			name: "safari_is_launched_with_open",
			path: "/Applications/Safari.app/Contents/MacOS/Safari",
			want: []string{open, "-a", "Safari", url},
		},
		{
			name: "firefox_keeps_its_own_launcher",
			path: "/usr/bin/firefox",
			want: []string{"/usr/bin/firefox", "--new-tab", url},
		},
		{
			name: "unknown_browser_is_executed_directly",
			path: "/opt/some-browser/bin/browser",
			want: []string{"/opt/some-browser/bin/browser", url},
		},
		{
			name: "chrome_without_sso_browser_profile",
			path: "/usr/bin/google-chrome",
			want: []string{"/usr/bin/google-chrome", "--no-first-run", "--no-default-browser-check", url},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := launcherForPath(tt.path, tt.profile)
			require.NoError(t, err)

			got, err := l.LaunchCommand(url, tt.profile)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLoginURLForPath(t *testing.T) {
	const url = "https://example.awsapps.com/start/#/device?user_code=ABCD-EFGH"
	const inContainer = "ext+granted-containers:name=admin&url=https%3A%2F%2Fexample.awsapps.com%2Fstart%2F%23%2Fdevice%3Fuser_code%3DABCD-EFGH"

	tests := []struct {
		name    string
		path    string
		profile string
		want    string
	}{
		{name: "firefox_with_profile_uses_container", path: "/Applications/Firefox.app/Contents/MacOS/firefox", profile: "admin", want: inContainer},
		{name: "zen_with_profile_uses_container", path: "/Applications/Zen.app/Contents/MacOS/zen", profile: "admin", want: inContainer},
		{name: "firefox_without_profile_is_unchanged", path: "/usr/bin/firefox", want: url},
		{name: "chrome_with_profile_is_unchanged", path: "/usr/bin/google-chrome", profile: "admin", want: url},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, loginURLForPath(tt.path, url, tt.profile))
		})
	}
}
