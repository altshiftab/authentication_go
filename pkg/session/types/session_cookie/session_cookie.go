package session_cookie

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/altshiftab/authentication_go/pkg/session/types/session_cookie/session_cookie_config"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
)

type Cookie = http.Cookie

func makeSessionCookie(value string, expiresAt time.Time, name string, domain string, sameSite http.SameSite) *http.Cookie {
	//nolint:gosec // G124: Secure and HttpOnly are fixed; SameSite is the caller's, Lax unless configured.
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Domain:   domain,
		Expires:  expiresAt,
		Secure:   true,
		HttpOnly: true,
		SameSite: sameSite,
	}
}

func New(tokenString string, expiresAt time.Time, name string, domain string, options ...session_cookie_config.Option) (*http.Cookie, error) {
	if tokenString == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("jwt token string"))
	}

	if name == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("cookie name"))
	}

	if domain == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("cookie domain"))
	}

	config := session_cookie_config.New(options...)

	return makeSessionCookie(tokenString, expiresAt, name, domain, config.SameSite), nil
}

// Expired is the session cookie of the name and domain as a browser is told to drop it: no value, a
// Max-Age of 0 and an expiry in the past, with the attributes New gives it, so that it names the same
// cookie. It drops that cookie alone, where Clear-Site-Data: "cookies" drops every cookie of the site,
// the registrable domain's, those of every other service under it included.
func Expired(name string, domain string, options ...session_cookie_config.Option) (*http.Cookie, error) {
	if name == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("cookie name"))
	}

	if domain == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("cookie domain"))
	}

	config := session_cookie_config.New(options...)

	//nolint:gosec // G124: makeSessionCookie fixes Secure and HttpOnly; SameSite is the caller's, as in New.
	cookie := makeSessionCookie("", time.Unix(0, 0), name, domain, config.SameSite)
	cookie.MaxAge = -1

	return cookie, nil
}

func Attributes(domain string, options ...session_cookie_config.Option) string {
	config := session_cookie_config.New(options...)

	c := makeSessionCookie("", time.Time{}, "", domain, config.SameSite)
	if c == nil {
		return ""
	}

	var parts []string

	if len(c.Path) > 0 {
		parts = append(parts, "Path="+c.Path)
	}
	if len(c.Domain) > 0 {
		parts = append(parts, "Domain="+c.Domain)
	}
	if !c.Expires.IsZero() {
		parts = append(parts, "Expires="+c.Expires.UTC().Format(http.TimeFormat))
	}
	if c.MaxAge > 0 {
		parts = append(parts, fmt.Sprintf("Max-Age=%d", c.MaxAge))
	} else if c.MaxAge < 0 {
		parts = append(parts, "Max-Age=0")
	}
	if c.Secure {
		parts = append(parts, "Secure")
	}
	if c.HttpOnly {
		parts = append(parts, "HttpOnly")
	}
	switch c.SameSite {
	case http.SameSiteLaxMode:
		parts = append(parts, "SameSite=Lax")
	case http.SameSiteStrictMode:
		parts = append(parts, "SameSite=Strict")
	case http.SameSiteNoneMode:
		parts = append(parts, "SameSite=None")
	case http.SameSiteDefaultMode:
	}

	return strings.Join(parts, "; ")
}
