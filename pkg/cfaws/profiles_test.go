package cfaws

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSSORegistrationScopes(t *testing.T) {
	writeSharedConfig(t, `[sso-session work]
sso_start_url = https://example.awsapps.com/start
sso_region = ap-southeast-2
sso_registration_scopes = sso:account:access,	 codewhisperer:completions

[profile session]
sso_session = work
sso_account_id = 123456789012
sso_role_name = ReadOnly

[profile granted]
granted_sso_start_url = https://example.awsapps.com/start
granted_sso_region = ap-southeast-2
granted_sso_account_id = 123456789012
granted_sso_role_name = ReadOnly
granted_sso_registration_scopes = sso-portal:*
credential_process = granted credential-process --profile granted

[profile legacy]
sso_start_url = https://example.awsapps.com/start
sso_region = ap-southeast-2
sso_account_id = 123456789012
sso_role_name = ReadOnly
`)
	profiles, err := LoadProfiles()
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		want []string
	}{
		{"session", []string{"sso:account:access", "codewhisperer:completions"}},
		{"granted", []string{"sso-portal:*"}},
		{"legacy", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile, err := profiles.LoadInitialisedProfile(context.Background(), tc.name)
			require.NoError(t, err)
			assert.Equal(t, tc.want, profile.SSOScopes())
		})
	}
}
