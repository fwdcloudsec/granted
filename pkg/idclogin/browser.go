package idclogin

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/common-fate/clio"
	"github.com/common-fate/clio/clierr"
	"github.com/fwdcloudsec/granted/pkg/browser"
	grantedConfig "github.com/fwdcloudsec/granted/pkg/config"
	"github.com/fwdcloudsec/granted/pkg/forkprocess"
	"github.com/fwdcloudsec/granted/pkg/launcher"
	defaultbrowser "github.com/pkg/browser"
)

// openBrowser opens the given URL in the user's configured browser,
// respecting Granted's custom browser settings. If the browser fails to open,
// it returns an error.
func openBrowser(url string, browserProfile string) error {
	config, err := grantedConfig.Load()
	if err != nil {
		return err
	}

	if config.SSOBrowserLaunchTemplate != nil {
		return openWithLaunchTemplate(config, url, browserProfile)
	}

	if config.CustomSSOBrowserPath != "" {
		return openWithCustomPath(config.CustomSSOBrowserPath, url, browserProfile)
	}

	// OpenURL waits for the opener to exit. If the opener inherits the
	// terminal, a terminal browser such as lynx runs interactively and blocks
	// the login. Nil connects the output to the null device.
	defaultbrowser.Stdout = nil
	defaultbrowser.Stderr = nil
	return defaultbrowser.OpenURL(url)
}

func openWithLaunchTemplate(config *grantedConfig.Config, url string, browserProfile string) error {
	l, err := launcher.CustomFromLaunchTemplate(config.SSOBrowserLaunchTemplate, []string{})
	if errors.Is(err, launcher.ErrLaunchTemplateNotConfigured) {
		return errors.New("error configuring custom browser, ensure that [SSOBrowserLaunchTemplate] is specified in your Granted config file")
	}
	if err != nil {
		return err
	}

	return launch(l, url, browserProfile)
}

// openWithCustomPath launches the browser configured as CustomSSOBrowserPath.
//
// Browsers that Granted recognises are launched through their own Launcher,
// because not all of them accept a URL as a bare argument. Safari in particular
// resolves one as a file path relative to its sandbox container, which silently
// opens the wrong page. Anything Granted does not recognise keeps being executed
// directly, which is the behaviour those configurations already have.
func openWithCustomPath(browserPath, url, browserProfile string) error {
	l, err := launcherForPath(browserPath, browserProfile)
	if err != nil {
		return err
	}
	return launch(l, loginURLForPath(browserPath, url, browserProfile), browserProfile)
}

// loginURLForPath returns the URL to hand to the browser at browserPath.
// Firefox-based browsers isolate sessions in containers rather than profiles,
// so with a browser profile set the login opens in a container of that name.
func loginURLForPath(browserPath, url, browserProfile string) string {
	if browserProfile != "" && launcher.SupportsContainers(browser.GetBrowserKey(browserPath)) {
		return launcher.ContainerURL(browserProfile, url)
	}
	return url
}

func launcherForPath(browserPath, browserProfile string) (launcher.Launcher, error) {
	key := browser.GetBrowserKey(browserPath)

	l, err := launcher.ForBrowser(key, browserPath, browserProfile)
	if errors.Is(err, launcher.ErrUnsupportedBrowser) {
		clio.Debugf("no known browser at %s, launching it directly", browserPath)
		return launcher.Direct{ExecutablePath: browserPath}, nil
	}
	if err != nil {
		return nil, err
	}
	return l, nil
}

// launch runs a Launcher's command, detaching the browser from Granted so that
// it outlives the CLI process.
func launch(l launcher.Launcher, url, browserProfile string) error {
	args, err := l.LaunchCommand(url, browserProfile)
	if err != nil {
		return fmt.Errorf("error building browser launch command: %w", err)
	}

	if l.UseForkProcess() {
		clio.Debugf("running command using forkprocess: %s", args)
		cmd, err := forkprocess.New(args...)
		if err != nil {
			return err
		}
		return cmd.Start()
	}

	clio.Debugf("running command without forkprocess: %s", args)
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	// The browser command is built from the user's local Granted configuration
	// file, not from untrusted input.
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// OpenBrowserWithFallbackMessage opens the browser and logs a helpful message if it fails.
// For SSOBrowserLaunchTemplate failures, this returns a hard error to match
// the original device code flow behavior. For other browser methods, failures
// are logged silently since the URL is printed for manual access.
func OpenBrowserWithFallbackMessage(url string, browserProfile string) error {
	clio.Info("If the browser does not open automatically, please open this link: " + url)
	err := openBrowser(url, browserProfile)
	if err != nil {
		// Check if the error originated from a configured launch template.
		// Launch template failures should be surfaced to the user as they
		// indicate a misconfiguration, matching the pre-existing behavior.
		config, loadErr := grantedConfig.Load()
		if loadErr == nil && config.SSOBrowserLaunchTemplate != nil {
			return clierr.New(fmt.Sprintf("Granted was unable to open a browser session automatically due to the following error: %s", err.Error()),
				clierr.Info("You can open the browser session manually using the following url:"),
				clierr.Info(url),
			)
		}
		// For default browser and custom path, fail silently
		clio.Debug(err.Error())
	}
	return nil
}
