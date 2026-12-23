package prompt

import (
	"io"
	"os"
	"strings"
	"testing"

	"charm.land/huh/v2"
	"github.com/fwdcloudsec/granted/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelect(t *testing.T) {
	tests := []struct {
		name    string
		vimMode bool
		keys    string
		want    string
	}{
		{name: "typing filters by default", keys: "jump\r", want: "jumpbox"},
		{name: "letters that are vim motions filter by default", keys: "staging\r", want: "staging"},
		{name: "vim mode moves with j", vimMode: true, keys: "j\r", want: "acme-prod"},
		{name: "vim mode filters after a slash", vimMode: true, keys: "/jump\r", want: "jumpbox"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", "")
			require.NoError(t, config.SetupConfigFolder())
			cfg := config.Config{VimMode: tt.vimMode}
			require.NoError(t, cfg.Save())

			var got string
			form := Select("Pick a profile", huh.NewSelect[string]().
				Options(huh.NewOptions("acme-dev", "acme-prod", "jumpbox", "staging")...).
				Value(&got))
			if !tt.vimMode {
				// huh hides a field's own title while filtering
				assert.Contains(t, form.View(), "Pick a profile")
			}

			require.NoError(t, form.WithInput(strings.NewReader(tt.keys)).WithOutput(io.Discard).Run())
			assert.Equal(t, tt.want, got)
		})
	}
}

// A config that can't be read must not stop a prompt.
func TestSelectWithBrokenConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	require.NoError(t, config.SetupConfigFolder())
	path, err := config.GrantedConfigFilePath()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("not valid toml"), 0600))

	var got string
	form := Select("Pick a profile", huh.NewSelect[string]().
		Options(huh.NewOptions("acme-dev", "jumpbox")...).
		Value(&got))

	require.NoError(t, form.WithInput(strings.NewReader("jump\r")).WithOutput(io.Discard).Run())
	assert.Equal(t, "jumpbox", got)
}
