package provider_claims

import (
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	ssoErrors "github.com/altshiftab/authentication_go/pkg/sso/errors"
)

func TestGoogleClaimsVerifiedEmailAddress(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		claims      *GoogleClaims
		expected    string
		expectError bool
	}{
		{
			name:     "verified",
			claims:   &GoogleClaims{Email: "test@example.com", EmailVerified: true},
			expected: "test@example.com",
		},
		{
			name:        "empty email",
			claims:      &GoogleClaims{EmailVerified: true},
			expectError: true,
		},
		{
			name:        "unverified email",
			claims:      &GoogleClaims{Email: "test@example.com"},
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

func TestMicrosoftClaimsVerifiedEmailAddress(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		claims      *MicrosoftClaims
		expected    string
		expectError bool
	}{
		{
			name:     "email present",
			claims:   &MicrosoftClaims{Email: "test@example.com"},
			expected: "test@example.com",
		},
		{
			name:        "empty email",
			claims:      &MicrosoftClaims{PreferredUsername: "test@example.com"},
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

func TestAuthenticationContextStrongAuthentication(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                  string
		authenticationContext *AuthenticationContext
		expected              bool
	}{
		{name: "nil context", authenticationContext: nil},
		{name: "no method references", authenticationContext: &AuthenticationContext{}},
		{
			name:                  "single factor",
			authenticationContext: &AuthenticationContext{MethodReferences: []string{"pwd"}},
		},
		{
			name:                  "google style",
			authenticationContext: &AuthenticationContext{MethodReferences: []string{"mfa", "pwd", "tel"}},
			expected:              true,
		},
		{
			name:                  "microsoft multipleauthn",
			authenticationContext: &AuthenticationContext{MethodReferences: []string{"pwd", "multipleauthn"}},
			expected:              true,
		},
		{
			name:                  "case insensitive",
			authenticationContext: &AuthenticationContext{MethodReferences: []string{"MFA"}},
			expected:              true,
		},
		{
			// Google reports a security key this way and does not add "mfa"; it is unphishable and
			// no weaker, so it counts.
			name:                  "google hardware key without mfa",
			authenticationContext: &AuthenticationContext{MethodReferences: []string{"hwk"}},
			expected:              true,
		},
		{
			name:                  "google passkey without mfa",
			authenticationContext: &AuthenticationContext{MethodReferences: []string{"swk"}},
			expected:              true,
		},
		{
			// Microsoft reports FIDO2 this way rather than as "mfa".
			name:                  "microsoft fido2 without mfa",
			authenticationContext: &AuthenticationContext{MethodReferences: []string{"fido2"}},
			expected:              true,
		},
		{
			// An existing Windows session is not a second factor.
			name:                  "windows integrated authentication",
			authenticationContext: &AuthenticationContext{MethodReferences: []string{"wia"}},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := testCase.authenticationContext.StrongAuthentication(); got != testCase.expected {
				t.Errorf("got %t, expected %t", got, testCase.expected)
			}
		})
	}
}

func TestProviderClaimsAuthenticationContext(t *testing.T) {
	t.Parallel()

	googleClaims := &GoogleClaims{Amr: []string{"mfa", "pwd"}, Acr: "google-acr", AuthTime: 1786868673}
	googleContext := googleClaims.AuthenticationContext()
	if googleContext == nil || !googleContext.StrongAuthentication() {
		t.Errorf("expected google claims to report multi factor")
	}
	if googleContext.ContextClass != "google-acr" || googleContext.AuthenticatedAt != 1786868673 {
		t.Errorf("google context: got %+v", googleContext)
	}

	microsoftClaims := &MicrosoftClaims{Amr: []string{"pwd"}, Acr: "1", AuthTime: 1786868673}
	microsoftContext := microsoftClaims.AuthenticationContext()
	if microsoftContext == nil || microsoftContext.StrongAuthentication() {
		t.Errorf("expected microsoft claims not to report multi factor")
	}
	if microsoftContext.ContextClass != "1" {
		t.Errorf("microsoft context: got %+v", microsoftContext)
	}
}

func TestOrganizationIdentifier(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		claims   ProviderClaims
		expected string
	}{
		{
			name:     "google workspace",
			claims:   &GoogleClaims{Hd: "example.com"},
			expected: "example.com",
		},
		{
			// Google omits the hosted domain entirely for a personal account.
			name:   "google consumer",
			claims: &GoogleClaims{},
		},
		{
			name:     "microsoft work account",
			claims:   &MicrosoftClaims{Tid: "8c2b4d1e-0000-4a2f-9c3d-111122223333"},
			expected: "8c2b4d1e-0000-4a2f-9c3d-111122223333",
		},
		{
			// A personal Microsoft account carries the consumer tenant rather than nothing, so
			// testing for an empty tenant alone would let it through.
			name:   "microsoft personal account",
			claims: &MicrosoftClaims{Tid: ConsumerTenantIdentifier},
		},
		{
			name:   "microsoft personal account, upper case",
			claims: &MicrosoftClaims{Tid: strings.ToUpper(ConsumerTenantIdentifier)},
		},
		{
			// The standard claims name no organization at all.
			name:   "openid provider",
			claims: &OidcClaims{Sub: "account-id", Email: "test@example.com", EmailVerified: true},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := testCase.claims.OrganizationIdentifier(); got != testCase.expected {
				t.Errorf("got %q, expected %q", got, testCase.expected)
			}
		})
	}
}

func TestHasAnyMethodReference(t *testing.T) {
	t.Parallel()

	authenticationContext := &AuthenticationContext{MethodReferences: []string{"pwd", "x509"}}

	// A deployment can name the methods it accepts, rather than taking the default set.
	if !authenticationContext.HasAnyMethodReference([]string{"x509", "smartcard"}) {
		t.Errorf("expected the stated x509 method to be accepted")
	}
	if authenticationContext.HasAnyMethodReference(StrongAuthenticationMethodReferences) {
		t.Errorf("expected x509 not to satisfy the default set")
	}
	if authenticationContext.HasAnyMethodReference(nil) {
		t.Errorf("expected an empty set to accept nothing")
	}
}

// The "xms_edov" claim is read in whatever form it comes, decoded as the callback decodes an ID
// token, and never fails the claims around it: the address and the tenant are read all the same.
func TestMicrosoftClaimsEmailDomainOwnerVerified(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		xmsEdov string
		want    string
	}{
		{name: "absent", want: FlagAbsent},
		{name: "null", xmsEdov: `null`, want: FlagAbsent},
		{name: "true", xmsEdov: `true`, want: FlagTrue},
		{name: "false", xmsEdov: `false`, want: FlagFalse},
		{name: "the string true", xmsEdov: `"true"`, want: FlagTrue},
		{name: "the string False", xmsEdov: `"False"`, want: FlagFalse},
		{name: "one", xmsEdov: `1`, want: FlagTrue},
		{name: "the string zero", xmsEdov: `"0"`, want: FlagFalse},
		{name: "a string not understood", xmsEdov: `"maybe"`, want: FlagUnreadable},
		{name: "an object", xmsEdov: `{"value":true}`, want: FlagUnreadable},
		{name: "an array", xmsEdov: `[true]`, want: FlagUnreadable},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			payload := `{"email":"user@example.com","tid":"tenant-1","sub":"subject-1"`
			if testCase.xmsEdov != "" {
				payload += `,"xms_edov":` + testCase.xmsEdov
			}
			payload += `}`

			var claims MicrosoftClaims
			if err := json.Unmarshal([]byte(payload), &claims); err != nil {
				t.Fatalf("json unmarshal: %v", err)
			}
			if got := claims.EmailDomainOwnerVerified(); got != testCase.want {
				t.Errorf("got %q, want %q", got, testCase.want)
			}
			if claims.Email != "user@example.com" || claims.Tid != "tenant-1" {
				t.Errorf("the claims around it were not read: %+v", claims)
			}
		})
	}
}

// Microsoft's claims say whether the domain is verified; the interface is how the callback asks.
var _ EmailDomainOwnerVerifier = (*MicrosoftClaims)(nil)

// TestOidcClaims covers reading an ID token's payload as OidcClaims, as a login signing in through
// another authentication_go service does: the address only where it is stated verified, the
// authentication as stated, and no organization.
func TestOidcClaims(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name            string
		payload         string
		wantAddress     string
		wantForbidden   bool
		wantSubject     string
		wantMethods     []string
		wantClass       string
		wantAuthTime    int64
		wantStrongLogin bool
	}{
		{
			name:            "verified, with the authentication stated",
			payload:         `{"iss":"https://login.example.com","sub":"account-id","email":"test@example.com","email_verified":true,"amr":["ext","mfa"],"acr":"urn:example:mfa","auth_time":1786868673}`,
			wantAddress:     "test@example.com",
			wantSubject:     "account-id",
			wantMethods:     []string{"ext", "mfa"},
			wantClass:       "urn:example:mfa",
			wantAuthTime:    1786868673,
			wantStrongLogin: true,
		},
		{
			name:        "verified, the authentication not stated",
			payload:     `{"sub":"account-id","email":"test@example.com","email_verified":true}`,
			wantAddress: "test@example.com",
			wantSubject: "account-id",
		},
		{
			name:          "not verified",
			payload:       `{"sub":"account-id","email":"test@example.com","email_verified":false}`,
			wantForbidden: true,
			wantSubject:   "account-id",
		},
		{
			name:          "verification not stated",
			payload:       `{"sub":"account-id","email":"test@example.com"}`,
			wantForbidden: true,
			wantSubject:   "account-id",
		},
		{
			name:          "no address",
			payload:       `{"sub":"account-id","email_verified":true}`,
			wantForbidden: true,
			wantSubject:   "account-id",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var claims OidcClaims
			if err := json.Unmarshal([]byte(testCase.payload), &claims); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			address, err := claims.VerifiedEmailAddress()
			if testCase.wantForbidden {
				if !errors.Is(err, ssoErrors.ErrForbiddenUser) {
					t.Errorf("verified email address: got %q, %v, want a forbidden user error", address, err)
				}
			} else if err != nil || address != testCase.wantAddress {
				t.Errorf("verified email address: got %q, %v, want %q", address, err, testCase.wantAddress)
			}

			if got := claims.Subject(); got != testCase.wantSubject {
				t.Errorf("subject: got %q, want %q", got, testCase.wantSubject)
			}
			if got := claims.OrganizationIdentifier(); got != "" {
				t.Errorf("organization identifier: got %q, want none", got)
			}

			authenticationContext := claims.AuthenticationContext()
			if authenticationContext == nil {
				t.Fatal("authentication context: got nil")
			}
			if !slices.Equal(authenticationContext.MethodReferences, testCase.wantMethods) ||
				authenticationContext.ContextClass != testCase.wantClass ||
				authenticationContext.AuthenticatedAt != testCase.wantAuthTime {
				t.Errorf(
					"authentication context: got %+v, want %q, %q and %d",
					authenticationContext, testCase.wantMethods, testCase.wantClass, testCase.wantAuthTime,
				)
			}
			if got := authenticationContext.StrongAuthentication(); got != testCase.wantStrongLogin {
				t.Errorf("strong authentication: got %v, want %v", got, testCase.wantStrongLogin)
			}
		})
	}
}

func TestAuthenticationContext_StatedMethodReferences(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                  string
		authenticationContext *AuthenticationContext
		want                  []string
	}{
		{name: "nothing said", authenticationContext: nil},
		{name: "no methods", authenticationContext: &AuthenticationContext{ContextClass: "1"}},
		{name: "methods", authenticationContext: &AuthenticationContext{MethodReferences: []string{"pwd", "mfa"}}, want: []string{"pwd", "mfa"}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := testCase.authenticationContext.StatedMethodReferences(); !slices.Equal(got, testCase.want) {
				t.Errorf("%s: got %q, want %q", testCase.name, got, testCase.want)
			}
		})
	}
}
