// Package login_endpoint starts the authorization code flow: it mints the state and the PKCE code
// verifier, records them as an oauth flow, and redirects the user to the provider.
//
// The "amr" claim, which callback_endpoint reads to decide whether a sign-in was multi-factor, is
// not requested here. It is a property of the registered application rather than of the individual
// authorization request, and no provider honours it as a "claims" request parameter:
//
//   - Microsoft. Add "amr" to the app registration's optional id token claims, either under Token
//     configuration in the portal or by patching optionalClaims.idToken over Microsoft Graph. It is
//     a v2.0-specific optional claim, so it is absent from the token until it is configured, and it
//     is absent from the discovery document's claims_supported whether configured or not.
//   - Google. Not available at all. Google's id token has no "amr" claim, so GoogleClaims.Amr is
//     always empty and no configuration changes that.
package login_endpoint

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/altshiftab/authentication_go/pkg/database/types/oauth_flow"
	"github.com/altshiftab/authentication_go/pkg/redirect_scheme"
	"github.com/altshiftab/authentication_go/pkg/sso/nonce"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/login_endpoint/login_endpoint_config"
	altshiftDatabase "github.com/altshiftab/utils_go/pkg/database"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/url_allower"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/url_allower/url_allower_config"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	muxUtils "github.com/altshiftab/utils_go/pkg/http/mux/utils"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
	altshiftNet "github.com/altshiftab/utils_go/pkg/net"
	altshiftOauth2 "github.com/altshiftab/utils_go/pkg/oauth2"
	"github.com/altshiftab/utils_go/pkg/oauth2/types/auth_code_option"
	altshiftOauth2Config "github.com/altshiftab/utils_go/pkg/oauth2/types/config"
	altshiftReflect "github.com/altshiftab/utils_go/pkg/reflect"
)

// ErrNotHostName is an allowed redirect host that is not a host name alone: one with a port, a
// scheme or a path, which no URL's host is compared as.
var ErrNotHostName = errors.New("not a host name")

func makeCodeVerifier() (string, error) {
	challenge := make([]byte, 96)
	if _, err := rand.Read(challenge); err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("rand read: %w", err))
	}

	return base64.RawURLEncoding.EncodeToString(challenge), nil
}

func makeState() (string, error) {
	state := make([]byte, 32)
	if _, err := rand.Read(state); err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("rand read: %w", err))
	}
	return base64.RawURLEncoding.EncodeToString(state), nil
}

type UrlInput struct {
	RedirectUrl string `json:"redirect"`
}

func (u *UrlInput) URL() string {
	return u.RedirectUrl
}

type Endpoint struct {
	*initialization_endpoint.Endpoint
	CallbackCookieName string
	CallbackPath       string
	OauthFlowDuration  time.Duration
	// Nonce has the authorization request carry a nonce derived from the flow's code verifier.
	Nonce bool
	// AllowedRedirectHosts, where set, are the only hosts the browser may be sent to once signed
	// in, in place of every host of the domain the endpoint is initialized with.
	AllowedRedirectHosts []string
	// RestrictRedirectHosts has Initialize refuse an endpoint naming no AllowedRedirectHosts, rather
	// than take it to allow every host of the domain.
	RestrictRedirectHosts bool

	makeState        func() (string, error)
	makeCodeVerifier func() (string, error)
	insertOauthFlow  func(ctx context.Context, state string, codeVerifier string, redirectUrl string, expirationDuration time.Duration, database *sql.DB) (*oauth_flow.Flow, error)
}

func (e *Endpoint) Initialize(domain string, oauthConfig *altshiftOauth2Config.Config, db *sql.DB) error {
	if domain == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("domain"))
	}

	if oauthConfig == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("oauth config"))
	}

	if db == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("sql db"))
	}

	if e.insertOauthFlow == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("insert oauth flow"))
	}

	allowLocalhost := altshiftNet.IsLocalhost(domain)

	// The allower admits a URL whose host is of an allowed registered domain or is an allowed host,
	// so the hosts replace the domain rather than join it.
	allowedRedirects := url_allower_config.WithAllowedRegisteredDomains([]string{domain})
	if e.RestrictRedirectHosts && len(e.AllowedRedirectHosts) == 0 {
		return altshiftErrors.NewWithTrace(empty_error.New("allowed redirect hosts"))
	}
	if len(e.AllowedRedirectHosts) > 0 {
		// The allower compares a URL's host lower-cased and without its port, so a host is named so.
		hosts := make([]string, 0, len(e.AllowedRedirectHosts))
		for _, host := range e.AllowedRedirectHosts {
			if host == "" {
				return altshiftErrors.NewWithTrace(empty_error.New("allowed redirect host"))
			}
			if strings.ContainsAny(host, ":/?#@[] \t") {
				return altshiftErrors.NewWithTrace(fmt.Errorf("%w: %q", ErrNotHostName, host))
			}
			hosts = append(hosts, strings.ToLower(host))
		}
		allowedRedirects = url_allower_config.WithAllowedDomains(hosts)
	}

	e.UrlParser = adapter.New(
		url_allower.New(
			query_extractor.New[*UrlInput](),
			url_allower_config.WithAllowLocalhost(allowLocalhost),
			allowedRedirects,
		),
	)

	e.Handler = func(request *http.Request, body []byte) (*muxResponse.Response, *response_error.ResponseError) {
		ctx := request.Context()

		redirectUrl, responseError := muxUtils.GetServerNonZeroParsedRequestUrl[*url.URL](ctx)
		if responseError != nil {
			return nil, responseError
		}

		// The allower holds the host to the site, which says nothing of the scheme. The browser is
		// sent here once signed in, so it is held to https, or to http on this machine where the
		// service is run on it.
		if !redirect_scheme.Allowed(redirectUrl, allowLocalhost) {
			return nil, &response_error.ResponseError{
				ClientError: altshiftErrors.NewWithTrace(
					fmt.Errorf("%w: redirect url scheme", altshiftErrors.ErrValidationError),
					redirectUrl.Scheme,
				),
				ProblemDetail: problem_detail.New(
					http.StatusBadRequest,
					problem_detail_config.WithDetail("The redirect URL must be an https URL."),
				),
			}
		}

		redirectUrlString := redirectUrl.String()
		if redirectUrlString == "" {
			// NOTE: Should be impossible. Should be covered by `url_allower`.
			return nil, &response_error.ResponseError{
				ClientError: altshiftErrors.NewWithTrace(empty_error.New("redirect url")),
				ProblemDetail: problem_detail.New(
					http.StatusBadRequest,
					problem_detail_config.WithDetail("The redirect URL is empty."),
				),
			}
		}

		codeVerifier, err := e.makeCodeVerifier()
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("make code verifier: %w", err)),
			}
		}
		if codeVerifier == "" {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(empty_error.New("code verifier")),
			}
		}

		state, err := e.makeState()
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("make state: %w", err)),
			}
		}
		if state == "" {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(empty_error.New("state")),
			}
		}

		dbCtx, dbCtxCancel := altshiftDatabase.MakeTimeoutCtx(ctx)
		defer dbCtxCancel()

		oauthFlow, err := e.insertOauthFlow(
			dbCtx,
			state,
			codeVerifier,
			redirectUrlString,
			e.OauthFlowDuration,
			db,
		)
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.New(fmt.Errorf("add oauth flow: %w", err), redirectUrlString),
			}
		}
		if oauthFlow == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("oauth flow")),
			}
		}
		oauthFlowId := oauthFlow.Id
		if oauthFlowId == "" {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(empty_error.New("oauth flow id")),
			}
		}
		oauthFlowExpiresAt := oauthFlow.ExpiresAt
		if oauthFlowExpiresAt == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("oauth flow expires at")),
			}
		}

		// No "claims" request parameter is sent. Neither provider answers one: Google ignores it
		// outright, and Microsoft fails the whole authorization with AADSTS50000 on the spec's
		// voluntary form, {"id_token":{"amr":null}}. The "amr" claim is turned on where the
		// application is registered instead -- see the package comment.
		authCodeOptions := altshiftOauth2.S256ChallengeOption(codeVerifier)
		if e.Nonce {
			authCodeOptions = append(authCodeOptions, auth_code_option.New("nonce", nonce.FromCodeVerifier(codeVerifier)))
		}

		callbackCookie := http.Cookie{
			Name:     e.CallbackCookieName,
			Value:    oauthFlowId,
			Path:     e.CallbackPath,
			Expires:  *oauthFlowExpiresAt,
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		}

		return &muxResponse.Response{
			StatusCode: http.StatusFound,
			Headers: []*muxResponse.HeaderEntry{
				{
					Name:  "Set-Cookie",
					Value: callbackCookie.String(),
				},
				{
					Name:  "Location",
					Value: oauthConfig.AuthCodeURL(state, authCodeOptions...),
				},
			},
		}, nil
	}

	e.Initialized = true

	return nil
}

func New(path, callbackPath string, options ...login_endpoint_config.Option) (*Endpoint, error) {
	if path == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("path"))
	}

	if callbackPath == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("callback path"))
	}

	config := login_endpoint_config.New(options...)
	return &Endpoint{
		Endpoint: &initialization_endpoint.Endpoint{
			Endpoint: &endpoint.Endpoint{
				Path:   path,
				Method: http.MethodGet,
				Public: true,
				Hint: &endpoint.Hint{
					InputType: altshiftReflect.TypeOf[UrlInput](),
				},
			},
		},
		CallbackCookieName:    config.CallbackCookieName,
		CallbackPath:          callbackPath,
		OauthFlowDuration:     config.OauthFlowDuration,
		Nonce:                 config.Nonce,
		AllowedRedirectHosts:  slices.Clone(config.AllowedRedirectHosts),
		RestrictRedirectHosts: config.RestrictRedirectHosts,

		makeState:        makeState,
		makeCodeVerifier: makeCodeVerifier,
		insertOauthFlow:  config.InsertOauthFlow,
	}, nil
}
