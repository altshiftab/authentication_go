package session_cookie

import (
	"net/http"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/session/types/session_cookie/session_cookie_config"
)

func TestNew(t *testing.T) {
	t.Parallel()

	expiresAt := time.Now().Add(time.Hour)

	testCases := []struct {
		name        string
		tokenString string
		cookieName  string
		domain      string
		options     []session_cookie_config.Option
		expectError bool
		check       func(t *testing.T, cookie *http.Cookie)
	}{
		{
			name:        "defaults",
			tokenString: "token",
			cookieName:  "session",
			domain:      "example.com",
			check: func(t *testing.T, cookie *http.Cookie) {
				if cookie.Value != "token" || cookie.Name != "session" || cookie.Domain != "example.com" {
					t.Errorf("cookie mismatch: %+v", cookie)
				}
				if cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly {
					t.Errorf("expected secure, http-only cookie on /: %+v", cookie)
				}
				if cookie.SameSite != session_cookie_config.DefaultSameSite {
					t.Errorf("same site: got %v", cookie.SameSite)
				}
				if !cookie.Expires.Equal(expiresAt) {
					t.Errorf("expires: got %v", cookie.Expires)
				}
			},
		},
		{
			name:        "with same site option",
			tokenString: "token",
			cookieName:  "session",
			domain:      "example.com",
			options:     []session_cookie_config.Option{session_cookie_config.WithSameSite(http.SameSiteStrictMode)},
			check: func(t *testing.T, cookie *http.Cookie) {
				if cookie.SameSite != http.SameSiteStrictMode {
					t.Errorf("same site: got %v", cookie.SameSite)
				}
			},
		},
		{name: "empty token", cookieName: "session", domain: "example.com", expectError: true},
		{name: "empty name", tokenString: "token", domain: "example.com", expectError: true},
		{name: "empty domain", tokenString: "token", cookieName: "session", expectError: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			cookie, err := New(testCase.tokenString, expiresAt, testCase.cookieName, testCase.domain, testCase.options...)
			if testCase.expectError {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("new: %v", err)
			}
			if cookie == nil {
				t.Fatalf("nil cookie")
			}

			testCase.check(t, cookie)
		})
	}
}

func TestAttributes(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		domain   string
		options  []session_cookie_config.Option
		expected string
	}{
		{
			name:     "defaults",
			domain:   "example.com",
			expected: "Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Lax",
		},
		{
			name:     "strict same site",
			domain:   "example.com",
			options:  []session_cookie_config.Option{session_cookie_config.WithSameSite(http.SameSiteStrictMode)},
			expected: "Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Strict",
		},
		{
			name:     "none same site",
			domain:   "example.com",
			options:  []session_cookie_config.Option{session_cookie_config.WithSameSite(http.SameSiteNoneMode)},
			expected: "Path=/; Domain=example.com; Secure; HttpOnly; SameSite=None",
		},
		{
			name:     "default same site mode",
			domain:   "example.com",
			options:  []session_cookie_config.Option{session_cookie_config.WithSameSite(http.SameSiteDefaultMode)},
			expected: "Path=/; Domain=example.com; Secure; HttpOnly",
		},
		{
			name:     "empty domain",
			expected: "Path=/; Secure; HttpOnly; SameSite=Lax",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if attributes := Attributes(testCase.domain, testCase.options...); attributes != testCase.expected {
				t.Errorf("attributes: got %q, want %q", attributes, testCase.expected)
			}
		})
	}
}

// TestExpired covers the cookie a browser is told to drop the session cookie with: the same name,
// domain, path and attributes as New's, no value, and a Max-Age of 0.
func TestExpired(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		cookieName   string
		domain       string
		options      []session_cookie_config.Option
		wantSameSite http.SameSite
		wantError    bool
	}{
		{name: "defaults", cookieName: "session", domain: "example.com", wantSameSite: session_cookie_config.DefaultSameSite},
		{
			name:         "another name, strict",
			cookieName:   "tenant_session",
			domain:       "acme.example.com",
			options:      []session_cookie_config.Option{session_cookie_config.WithSameSite(http.SameSiteStrictMode)},
			wantSameSite: http.SameSiteStrictMode,
		},
		{name: "empty name", domain: "example.com", wantError: true},
		{name: "empty domain", cookieName: "session", wantError: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			cookie, err := Expired(testCase.cookieName, testCase.domain, testCase.options...)
			if testCase.wantError {
				if err == nil || cookie != nil {
					t.Fatalf("%s: got %v, %v, want an error", testCase.name, cookie, err)
				}
				return
			}
			if err != nil || cookie == nil {
				t.Fatalf("%s: expired: %v", testCase.name, err)
			}

			// What the browser reads is the header, so the header is what is read back.
			parsed, err := http.ParseSetCookie(cookie.String())
			if err != nil || parsed == nil {
				t.Fatalf("%s: parse set-cookie %q: %v", testCase.name, cookie.String(), err)
			}
			if parsed.Name != testCase.cookieName || parsed.Domain != testCase.domain || parsed.Path != "/" {
				t.Errorf("%s: names another cookie: %+v", testCase.name, parsed)
			}
			if parsed.Value != "" || parsed.MaxAge >= 0 || !parsed.Expires.Before(time.Now()) {
				t.Errorf("%s: not expired: %q", testCase.name, cookie.String())
			}
			if !parsed.Secure || !parsed.HttpOnly || parsed.SameSite != testCase.wantSameSite {
				t.Errorf("%s: attributes differ from the session cookie's: %q", testCase.name, cookie.String())
			}
		})
	}
}
