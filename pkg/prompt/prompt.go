package prompt

import (
	"errors"
	"os"

	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"github.com/fwdcloudsec/granted/pkg/config"
)

// set max height to ensure longer outputs do no get cut off when displaying the selction
const maxFormHeight = 12

var NonEmpty = func(s string) error {
	if s == "" {
		return errors.New("response cannot be empty")
	}
	return nil
}

// Form wraps a single huh field in granted's theme. Output goes to stderr:
// stdout carries the GrantedAssume line the shell evals.
func Form(field huh.Field) *huh.Form {
	return themed(huh.NewGroup(field), lipgloss.Height(field.View()))
}

// Select is Form for a menu. Every menu should use it, so that they all behave
// the same: typing filters the options, unless VimMode is set in the config.
//
// title is a parameter because huh draws the filter in place of the field's own
// title. When the menu opens filtering, the title goes on the group above it.
func Select[T comparable](title string, field *huh.Select[T]) *huh.Form {
	if vimMode() {
		return Form(field.Title(title))
	}

	// shown only once filtering has stopped, e.g. after a validation error
	field = field.Title("Press / to filter").Filtering(true)
	height := lipgloss.Height(title) + lipgloss.Height(field.View())

	// the menu is already filtering, so don't offer '/' as a way to start
	keys := huh.NewDefaultKeyMap()
	keys.Select.Filter.SetEnabled(false)
	return themed(huh.NewGroup(field).Title(title), height).WithKeyMap(keys)
}

func themed(group *huh.Group, height int) *huh.Form {
	form := huh.NewForm(group).
		WithOutput(os.Stderr).
		WithTheme(theme{})

	// WithHeight pads a form out to the given height, so only tall fields get it
	if height > maxFormHeight {
		form = form.WithHeight(maxFormHeight)
	}
	return form
}

// vimMode reports the VimMode setting. A config that can't be read must not stop
// a prompt, so that counts as unset.
func vimMode() bool {
	cfg, err := config.Load()
	return err == nil && cfg.VimMode
}
