package prompt

import (
	"errors"
	"os"

	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"github.com/common-fate/clio"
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
	form := huh.NewForm(huh.NewGroup(field)).
		WithOutput(os.Stderr).
		WithTheme(theme{})

	// WithHeight pads a form out to the given height, so only tall fields get it
	if lipgloss.Height(field.View()) > maxFormHeight {
		form = form.WithHeight(maxFormHeight)
	}
	return form
}

// Select is Form for a menu. Every menu should use it, so that they all behave
// the same: typing filters the options, unless VimMode is set in the config.
func Select[T comparable](title string, field *huh.Select[T]) *huh.Form {
	cfg, err := config.Load()
	if err != nil {
		clio.Warnf("failed to load granted config, using default menu settings: %s", err)
	}
	if cfg != nil && cfg.VimMode {
		return Form(field.Title(title))
	}

	// huh draws the filter in place of the field's own title, so the real title
	// goes on the group. The field's title only shows once filtering has stopped,
	// e.g. after a validation error.
	field = field.Title("Press / to filter").Filtering(true)

	// the menu is already filtering, so don't offer '/' as a way to start
	keys := huh.NewDefaultKeyMap()
	keys.Select.Filter.SetEnabled(false)

	form := huh.NewForm(huh.NewGroup(field).Title(title)).
		WithOutput(os.Stderr).
		WithTheme(theme{}).
		WithKeyMap(keys)

	if lipgloss.Height(title)+lipgloss.Height(field.View()) > maxFormHeight {
		form = form.WithHeight(maxFormHeight)
	}
	return form
}
