package cfaws

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeCacheFile(t *testing.T, key, startURL, accessToken string) {
	t.Helper()
	dir := filepath.Join(os.Getenv("HOME"), ".aws", "sso", "cache")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name, err := getCacheFileName(key)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"startUrl":"` + startURL + `","region":"eu-west-1","accessToken":"` + accessToken +
		`","expiresAt":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestGetValidSSOTokenFromPlaintextCache(t *testing.T) {
	const startURL = "https://d-1234567890.awsapps.com/start"

	tests := []struct {
		name        string
		files       map[string]string // cache key -> access token
		sessionName string
		want        string // "" means no token
	}{
		{
			name:        "session reads its own file",
			files:       map[string]string{"user": "user-token", "admin": "admin-token"},
			sessionName: "admin",
			want:        "admin-token",
		},
		{
			name:        "session ignores another session's token for the same start URL",
			files:       map[string]string{"user": "user-token"},
			sessionName: "admin",
			want:        "",
		},
		{
			name:        "profile without session still matches on start URL",
			files:       map[string]string{startURL: "legacy-token"},
			sessionName: "",
			want:        "legacy-token",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			for key, token := range tt.files {
				writeCacheFile(t, key, startURL, token)
			}

			got := GetValidSSOTokenFromPlaintextCache(startURL, tt.sessionName)

			switch {
			case tt.want == "" && got != nil:
				t.Fatalf("got token %q, want none", got.AccessToken)
			case tt.want != "" && got == nil:
				t.Fatalf("got no token, want %q", tt.want)
			case tt.want != "" && got.AccessToken != tt.want:
				t.Fatalf("got token %q, want %q", got.AccessToken, tt.want)
			}
		})
	}
}

func TestReadPlaintextSsoCredsRejectsOtherStartURL(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	writeCacheFile(t, "admin", "https://d-0000000000.awsapps.com/start", "other-token")

	if _, err := ReadPlaintextSsoCreds("https://d-1234567890.awsapps.com/start", "admin"); err == nil {
		t.Fatal("expected an error for a session file that belongs to another start URL")
	}
}
