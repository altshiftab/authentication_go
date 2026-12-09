package testing

import (
	"context"
	"errors"
	"testing"

	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager/session_manager_config"
	ssoErrors "github.com/altshiftab/authentication_go/pkg/sso/errors"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
)

func TestSetUp(t *testing.T) {
	t.Parallel()

	sessionManager, authenticatorWithKeyHandler, oauthConfig, signer := SetUp()
	if sessionManager == nil || authenticatorWithKeyHandler == nil || oauthConfig == nil || signer == nil {
		t.Fatalf("incomplete setup")
	}
	defer sessionManager.Db.Close()
}

func TestProviderClaimsVerifiedEmailAddress(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		claims      *ProviderClaims
		expected    string
		expectError bool
	}{
		{
			name:     "verified",
			claims:   &ProviderClaims{EmailAddress: EmailAddress, Verified: true},
			expected: EmailAddress,
		},
		{
			name:        "unverified",
			claims:      &ProviderClaims{EmailAddress: EmailAddress},
			expectError: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			emailAddress, err := testCase.claims.VerifiedEmailAddress()
			if testCase.expectError {
				if !errors.Is(err, ssoErrors.ErrForbiddenUser) {
					t.Fatalf("expected forbidden user error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("verified email address: %v", err)
			}

			if emailAddress != testCase.expected {
				t.Errorf("email address: got %q, want %q", emailAddress, testCase.expected)
			}
		})
	}
}

func TestNewUnknownAddressManager(t *testing.T) {
	t.Parallel()

	base, _, _, _ := SetUp()
	t.Cleanup(func() { _ = base.Db.Close() })

	hook := func(context.Context, *session_manager_config.SignIn) (*muxResponse.Response, *response_error.ResponseError) {
		return &muxResponse.Response{}, nil
	}

	testCases := []struct {
		name      string
		base      *session_manager.Manager
		hook      session_manager_config.UnknownAddressSignIn
		wantError bool
	}{
		{name: "a base and a hook", base: base, hook: hook},
		{name: "no base", hook: hook, wantError: true},
		{name: "no hook", base: base, wantError: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			manager, err := NewUnknownAddressManager(testCase.base, testCase.hook)
			if (err != nil) != testCase.wantError {
				t.Fatalf("%s: error %v, want one %t", testCase.name, err, testCase.wantError)
			}
			if !testCase.wantError && manager == nil {
				t.Errorf("%s: no manager", testCase.name)
			}
		})
	}
}
