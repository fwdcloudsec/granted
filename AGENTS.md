# Granted Development Guide

## Project Overview

Granted is a CLI for working with many AWS accounts. `assume` puts credentials
for an AWS profile into your shell or opens the AWS console in your browser.
`granted` manages settings, stored credentials and profile registries.

This guide applies to everyone, whether or not you use a coding agent. Setup
steps are in [CONTRIBUTING.md](./CONTRIBUTING.md). The module path is
`github.com/fwdcloudsec/granted`.

## Architecture

```
cmd/granted/main.go      Entry point for both commands, chosen by binary name
internal/build/          Version, binary names and config folder name
scripts/                 Shell wrappers that run assumego and set env vars
pkg/
  assume/                The assume command
  granted/               The granted command and its subcommands
    registry/            Profile registries
    settings/            granted settings
  cfaws/                 AWS profiles, and one Assumer per credential type
  idclogin/              IAM Identity Center login
  securestorage/         Tokens and credentials in the system keychain
  config/                Granted's own config file
  console/               AWS console URLs and the service map
  browser/               Browser detection and paths
  launcher/              Command used to open each browser
  prompt/                Interactive prompts, built on huh
```

### Key Patterns

- **One binary**: `assumego` is a symlink to `granted`. `main.go` picks the
  command from the name it was run as.
- **Stdout belongs to the shell**: the `assume` wrapper script parses what
  `assumego` prints to stdout. Send everything else to stderr, using `clio`.
- **Shell output is positional**: a new value goes at the end of the output in
  `pkg/assume/assume.go`, and each `scripts/assume*` wrapper that needs it must
  be updated to read it.
- **Prompts use huh directly**: wrap a field in `prompt.Form`, or use
  `prompt.Select` for menus. Do not add another prompt API.

### Shared Helpers

Use these instead of writing your own. If one almost fits, extend it.

- **`clio`**: all messages to the user and debug logs, such as `clio.Info`,
  `clio.Warn` and `clio.Debugw`. Use `clierr.New` for errors that tell the user
  how to fix the problem.
- **`pkg/cfaws`**: anything to do with AWS profiles, credentials, regions, SSO
  config and the AWS config file paths, such as `cfaws.LoadProfiles`,
  `cfaws.GetAWSConfigPath` and `cfaws.ExpandRegion`.
- **`pkg/config`**: Granted's settings and folders, such as `config.Load` and
  `config.GrantedStateFolder`.
- **`internal/build`**: version, binary and script names, such as
  `build.GrantedBinaryName`.

### Extending Granted

Implement an existing interface before adding a new one or a special case at the
call site.

- **Credential source**: implement `Assumer` in `pkg/cfaws` and add it to
  `assumers`. Order matters: specific types first, IAM last as the default.
- **Browser**: add its key and paths in `pkg/browser`, then return a `Launcher`
  from `launcher.ForBrowser`. Reuse a launcher if the browser is a Chrome or
  Firefox variant.
- **Profile registry type**: implement `Registry` in `pkg/granted/registry` and
  select it in `GetProfileRegistries`.
- **Stored secret**: wrap `SecureStorage` with its own `StorageSuffix`. Do not
  open the keyring directly.
- **Setting**: add a field to `config.Config`. Its zero value must keep the
  current behaviour. `granted settings set` finds string, bool and int fields
  by itself, but optional pointer fields need adding to its field map.
- **Console service**: add it to `ServiceMap` in `pkg/console`, and to
  `globalServiceMap` if it has no region.

## Build/Test/Lint Commands

- **Build**: `make cli` (installs `dgranted` and `dassume`)
- **Test**: `go test ./...` (single test:
  `go test ./pkg/<package> -run <TestName>`)
- **Vet**: `go vet ./...`
- **Lint**: `golangci-lint run`
- **Debug logs**: set `GRANTED_LOG=debug`

## Code Style Guidelines

- **Functions**: Follow the
  [rule of three](https://en.wikipedia.org/wiki/Rule_of_three_(computer_programming)).
  Leave code inline, even if it appears twice, and extract a function on the
  third use. The exception is logic that is hard to follow in place.
- **Wrappers**: Do not add functions or interfaces that only forward to a
  library or another function. Call it directly.
- **Reuse**: Check the shared helpers above and search the codebase before
  writing a new one. Prefer adding a parameter to an existing function over
  adding a near-copy.
- **Globals**: Keep variables in function scope. Only make one global if it is
  widely used across the codebase, and never so that a test can change it.
  `cli.Command` and `cli.Flag` definitions and build-time values are fine.
- **Error handling**: Return errors. Do not call `log.Fatal` or `os.Exit` from
  a command.
- **Naming**: Name functions for what they do. Capitalise initialisms in new
  names, as in `userID`.
- **Comments**: Explain why, never what the code already says.
- **Dependencies**: Avoid new ones. Justify any you add.

## Testing

- **No test-only hooks**: Never add production code that exists only so a test
  can swap it. Pass the value in as a parameter.
- **Fake the whole path**: If a test fakes a value, every function it reaches
  must use the fake.
- **Any machine**: Tests must pass on Linux and macOS, whatever is installed.
- **Isolation**: Use `t.TempDir()` and `t.Setenv()`. Never touch the real
  `~/.aws` or `~/.granted`.
- **Table driven tests**: Prefer adding a case to an existing table.

## Pull Requests

- **Scope**: No unrelated refactors, renames or formatting. Remove debug output,
  commented-out code and anything your change leaves unused.
- **Compatibility**: Keep existing flags, config keys and defaults working. Call
  out any behaviour change in the description.
- **Description**: Keep it short: what, why, how you tested it, and any AI use.
- **Review it first**: Read the whole diff against this guide before asking for
  a review.
