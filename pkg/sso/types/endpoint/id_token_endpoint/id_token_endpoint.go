package id_token_endpoint

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/altshiftab/authentication_go/pkg/log_options"
	"github.com/altshiftab/authentication_go/pkg/redirect_allowance"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/altshiftab/authentication_go/pkg/log_masking"
	"github.com/altshiftab/authentication_go/pkg/session/types/authentication_method"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager"
	ssoErrors "github.com/altshiftab/authentication_go/pkg/sso/errors"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/id_token_endpoint/id_token_endpoint_config"
	"github.com/altshiftab/authentication_go/pkg/sso/types/provider_claims"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader/body_setting"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/token_header_extractor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/token_header_extractor/token_header_extractor_config"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/url_allower"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/http/mux/utils"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor/http_context_extractor_config"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
	"github.com/altshiftab/utils_go/pkg/interfaces/comparer"
	altshiftJws "github.com/altshiftab/utils_go/pkg/json/jose/jws"
	authenticatorPkg "github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/authenticator"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/registered_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/validator/registered_claims_validator"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/validator/setting"
	"github.com/altshiftab/utils_go/pkg/schema"
)

type Endpoint[T provider_claims.ProviderClaims] struct {
	*initialization_endpoint.Endpoint

	// RequireOrganization refuses an account belonging to no organization; see the config.
	RequireOrganization bool

	// Log is what the sign-in's line and the request log say about the person signing in, and what
	// the service adds to them; see id_token_endpoint_config.WithLog.
	Log *log_options.Config

	// ReturnUrlDomain, where set, has the endpoint take an optional "redirect" query parameter
	// under it; see id_token_endpoint_config.WithReturnUrlDomain.
	ReturnUrlDomain string
	// AllowedReturnUrlHosts and AllowedReturnUrlDomains, where either is set, are what the return
	// URL's host may be in place of every host of ReturnUrlDomain: the hosts exactly, and the
	// domains with every name under them; see id_token_endpoint_config.WithAllowedReturnUrlHosts.
	AllowedReturnUrlHosts   []string
	AllowedReturnUrlDomains []string
	// RestrictReturnUrlHosts has Initialize refuse an endpoint naming no AllowedReturnUrlHosts or
	// AllowedReturnUrlDomains, rather than take it to allow every host of ReturnUrlDomain.
	RestrictReturnUrlHosts bool
}

// UrlInput is the endpoint's query where it takes a return URL: where the browser goes once signed
// in, if the page says.
type UrlInput struct {
	RedirectUrl string `json:"redirect,omitzero"`
}

func (u *UrlInput) URL() string {
	return u.RedirectUrl
}

// returnUrlParser is the query's return URL held to the allower, or an empty UrlInput where the
// query names none: the allower alone refuses a URL that is empty.
type returnUrlParser struct {
	query   request_parser.RequestParser[*UrlInput]
	allower *url_allower.Parser[*UrlInput]
}

func (p *returnUrlParser) Parse(request *http.Request) (*UrlInput, *response_error.ResponseError) {
	input, responseError := p.query.Parse(request)
	if responseError != nil {
		return nil, responseError
	}
	if input == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("url input")),
		}
	}
	if input.RedirectUrl == "" {
		return input, nil
	}

	if _, responseError := p.allower.Parse(request); responseError != nil {
		return nil, responseError
	}

	return input, nil
}

func newReturnUrlParser(domain string, hosts []string, domains []string, restrict bool) (*returnUrlParser, error) {
	allowance, err := redirect_allowance.Options(domain, hosts, domains, restrict)
	if err != nil {
		return nil, fmt.Errorf("redirect allowance options: %w", err)
	}

	query := query_extractor.New[*UrlInput]()
	return &returnUrlParser{query: query, allower: url_allower.New(query, allowance...)}, nil
}

var idTokenHeaderExtractor = token_header_extractor.New(
	token_header_extractor_config.WithProblemDetailStatusCode(http.StatusBadRequest),
)

// Initialize wires the endpoint. audience is this service's client id at the provider and issuers
// the values the provider writes in "iss"; both are required, and the endpoint holds every token to
// them itself, whatever the authenticator it is given checks.
//
// The authenticator's signature check says only that the provider signed the token, and a provider
// signs an ID token for every client of every developer: one obtained by any site the user signs in
// to carries the same signature and the same verified email address. An endpoint that took such a
// token without its audience checked would hand that site a session as the user -- which is what
// it did while the check was left to the caller, and every caller left it out.
func (e *Endpoint[T]) Initialize(
	idTokenAuthenticator *authenticatorPkg.AuthenticatorWithKeyHandler,
	sessionManager *session_manager.Manager,
	audience string,
	issuers []string,
) error {
	if idTokenAuthenticator == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("id token authenticator"))
	}

	if sessionManager == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("session manager"))
	}

	if audience == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("audience"))
	}

	if len(issuers) == 0 || slices.Contains(issuers, "") {
		return altshiftErrors.NewWithTrace(empty_error.New("issuers"))
	}

	// "iat" and "nbf" are skipped because the validator compares them with no leeway: a clock here a
	// moment behind the provider's would refuse a token minted a moment ago. "exp" bounds its life.
	claimsValidator := &registered_claims_validator.Validator{
		Settings: map[string]setting.Setting{
			"iss": setting.Required,
			"aud": setting.Required,
			"exp": setting.Required,
			"iat": setting.Skip,
			"nbf": setting.Skip,
		},
		Expected: &registered_claims_validator.ExpectedClaims{
			IssuerComparer:   comparer.NewEqualComparer(slices.Clone(issuers)...),
			AudienceComparer: comparer.NewEqualComparer(audience),
		},
	}

	takesReturnUrl := e.ReturnUrlDomain != ""
	if takesReturnUrl {
		returnUrlParser, err := newReturnUrlParser(
			e.ReturnUrlDomain,
			e.AllowedReturnUrlHosts,
			e.AllowedReturnUrlDomains,
			e.RestrictReturnUrlHosts,
		)
		if err != nil {
			return fmt.Errorf("new return url parser: %w", err)
		}
		e.UrlParser = adapter.New(returnUrlParser)
	} else if e.RestrictReturnUrlHosts || len(e.AllowedReturnUrlHosts) > 0 || len(e.AllowedReturnUrlDomains) > 0 {
		// Hosts to hold a return URL to, on an endpoint that takes none, are a setting gone astray.
		return altshiftErrors.NewWithTrace(empty_error.New("return url domain"))
	}

	e.Handler = func(request *http.Request, _ []byte) (*muxResponse.Response, *response_error.ResponseError) {
		ctx := request.Context()

		var returnUrl string
		if takesReturnUrl {
			urlInput, responseError := utils.GetServerNonZeroParsedRequestUrl[*UrlInput](ctx)
			if responseError != nil {
				return nil, responseError
			}
			returnUrl = urlInput.RedirectUrl
		}

		idToken, responseError := utils.GetServerNonZeroParsedRequestHeaders[string](ctx)
		if responseError != nil {
			return nil, responseError
		}

		if idToken == "" {
			return nil, &response_error.ResponseError{
				ClientError: altshiftErrors.NewWithTrace(empty_error.New("id token")),
				ProblemDetail: problem_detail.New(
					http.StatusBadRequest,
					problem_detail_config.WithDetail("The id token is empty."),
				),
			}
		}

		authenticatedIdToken, err := idTokenAuthenticator.Authenticate(ctx, idToken)
		if err != nil {
			wrappedErr := altshiftErrors.New(fmt.Errorf("authenticator with key handler authenticate: %w", err))
			if altshiftErrors.IsAny(err, altshiftErrors.ErrParseError, altshiftErrors.ErrValidationError, altshiftErrors.ErrVerificationError) {
				return nil, &response_error.ResponseError{
					ClientError: wrappedErr,
					ProblemDetail: problem_detail.New(
						http.StatusBadRequest,
						problem_detail_config.WithDetail("Invalid id token."),
					),
				}
			}
			return nil, &response_error.ResponseError{ServerError: wrappedErr}
		}
		if authenticatedIdToken == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("authenticated id token")),
			}
		}

		parsedClaims, err := registered_claims.NewParsedClaims(authenticatedIdToken.Payload)
		if err == nil {
			err = claimsValidator.Validate(parsedClaims)
		}
		if err != nil {
			return nil, &response_error.ResponseError{
				ClientError: altshiftErrors.NewWithTrace(
					fmt.Errorf("%w: id token claims: %w", altshiftErrors.ErrValidationError, err),
				),
				ProblemDetail: problem_detail.New(
					http.StatusBadRequest,
					problem_detail_config.WithDetail("Invalid id token."),
				),
			}
		}

		_, idTokenPayload, _, err := altshiftJws.Parse(idToken)
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("jwt parse: %w", err)),
			}
		}
		if len(idTokenPayload) == 0 {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(empty_error.New("id token payload")),
			}
		}

		var providerClaims T
		if err := json.Unmarshal(idTokenPayload, &providerClaims); err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("json unmarshal (id token payload): %w", err)),
			}
		}

		// An address the provider did not verify, or gave none of, is refused -- but only once the
		// identity provider's line is written, as the checks below are, so that the record of the
		// sign-in says the address was what it was refused for, and names the account by its id.
		emailAddress, err := providerClaims.VerifiedEmailAddress()
		var addressRefusal *response_error.ResponseError
		if err != nil {
			wrappedErr := altshiftErrors.New(
				fmt.Errorf("provider claims verified email address: %w", err),
				providerClaims.Subject(),
			)
			if !errors.Is(err, ssoErrors.ErrForbiddenUser) {
				return nil, &response_error.ResponseError{ServerError: wrappedErr}
			}
			addressRefusal = &response_error.ResponseError{
				ClientError: wrappedErr,
				ProblemDetail: problem_detail.New(
					http.StatusForbidden,
					problem_detail_config.WithDetail("The email address that is tied to the id token is unverified or invalid."),
				),
			}
		} else if emailAddress == "" {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(empty_error.New("email address")),
			}
		}

		organizationIdentifier := providerClaims.OrganizationIdentifier()

		// Resolved before the session is created, so that a refusal from the session manager — an
		// address with no account, a locked account — is attributed to the same user as a success.
		// Attached to the HTTP context rather than to one message, so it reaches the request log
		// too and correlates with the rest of the service by the same fields.
		if httpContext, ok := ctx.Value(muxPkg.MuxHttpContextContextKey).(*altshiftHttpTypes.HttpContext); ok && httpContext != nil {
			user := e.Log.User(providerClaims.Subject(), emailAddress)
			user.Domain = organizationIdentifier
			httpContext.User = user
		}

		// The same message and event as the authorization code flow's, so that one query answers who
		// signed in regardless of which route they took. How the address is named -- by its hash, by
		// itself, or not at all -- is the service's to say. As there, the line records the provider's
		// authentication, which the checks below can still refuse.
		logAttributes := []any{
			e.Log.Event(
				[]string{log_options.CategoryAuthentication},
				[]string{log_options.TypeStart},
				"identity_provider_authentication",
				log_options.OutcomeSuccess,
				"",
			),
			slog.Group("user", e.Log.UserAttrs(providerClaims.Subject(), emailAddress)...),
			slog.Group("organization", slog.String("id", organizationIdentifier)),
			slog.Bool("email_address_verified", addressRefusal == nil),
		}

		// Written only when the provider stated something. Unlike the authorization code flow, the
		// token here is minted for the front end and carries no authentication context at all from
		// some providers — Google has no "amr" claim and no configuration adds one. Reporting
		// strong_authentication:false in that case would read as a weak sign-in, when what happened
		// is that the provider was silent; absent fields say that without asserting it.
		if authenticationContext := providerClaims.AuthenticationContext(); authenticationContext != nil {
			if methodReferences := authenticationContext.MethodReferences; len(methodReferences) != 0 {
				logAttributes = append(
					logAttributes,
					slog.Any("authentication_method_references", methodReferences),
					slog.Bool("strong_authentication", authenticationContext.StrongAuthentication()),
				)
			}
			if contextClass := authenticationContext.ContextClass; contextClass != "" {
				logAttributes = append(logAttributes, slog.String("authentication_context_class", contextClass))
			}
			if authenticatedAt := authenticationContext.AuthenticatedAt; authenticatedAt != 0 {
				logAttributes = append(
					logAttributes,
					slog.Time("authenticated_at", time.Unix(authenticatedAt, 0).UTC()),
				)
			}
		}
		slog.InfoContext(ctx, "An identity provider authenticated a user.", e.Log.Attrs(logAttributes...)...)

		if addressRefusal != nil {
			return nil, addressRefusal
		}

		// A personal account belongs to no organization and so carries no identifier, which is what
		// makes this keep consumer accounts out. Refused after the sign-in is logged, so that the
		// refusal names the account it concerned.
		if e.RequireOrganization && organizationIdentifier == "" {
			return nil, &response_error.ResponseError{
				ClientError: altshiftErrors.NewWithTrace(ssoErrors.ErrForbiddenUser, organizationIdentifier),
				ProblemDetail: problem_detail.New(
					http.StatusForbidden,
					problem_detail_config.WithDetail("The account does not belong to an organization."),
				),
			}
		}

		idTokenHash := sha256.Sum256([]byte(idToken))

		// Where the sign-in leads is told the session manager only for a sign-in by an address
		// with no account, which the service may answer by it; an account's session is the same
		// wherever the browser goes next.
		sessionCtx := ctx
		if returnUrl != "" {
			sessionCtx = session_manager.ContextWithReturnUrl(ctx, returnUrl)
		}

		response, responseError := sessionManager.CreateSession(
			sessionCtx,
			authentication_method.Sso,
			strings.ToLower(emailAddress),
			idTokenHash[:],
			providerClaims.AuthenticationContext().StatedMethodReferences()...,
		)
		if responseError != nil {
			return nil, responseError
		}
		if response == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("response")),
			}
		}

		return response, nil
	}

	e.Initialized = true
	return nil
}

func New[T provider_claims.ProviderClaims](path string, options ...id_token_endpoint_config.Option) (*Endpoint[T], error) {
	if path == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("path"))
	}

	config := id_token_endpoint_config.New(options...)
	return &Endpoint[T]{
		Endpoint: &initialization_endpoint.Endpoint{
			Endpoint: &endpoint.Endpoint{
				Path:         path,
				Method:       http.MethodPost,
				UrlParser:    adapter.New(query_extractor.Empty),
				HeaderParser: adapter.New(idTokenHeaderExtractor),
				BodyLoader:   &body_loader.Loader{Setting: body_setting.Forbidden},
				Public:       true,
			},
		},
		RequireOrganization:     config.RequireOrganization,
		Log:                     config.Log,
		ReturnUrlDomain:         config.ReturnUrlDomain,
		AllowedReturnUrlHosts:   slices.Clone(config.AllowedReturnUrlHosts),
		AllowedReturnUrlDomains: slices.Clone(config.AllowedReturnUrlDomains),
		RestrictReturnUrlHosts:  config.RestrictReturnUrlHosts,
	}, nil
}

// MaskedUrlParams is empty: the token is sent in a header, not the URL, and the return URL, where
// the endpoint takes one, is the service's own address, as the login endpoint's is.
func (e *Endpoint[T]) MaskedUrlParams() []*schema.Url {
	return nil
}

// MaskedBodyFields is nothing: the token is in a header, and the endpoint exchanges nothing with
// another service.
func (e *Endpoint[T]) MaskedBodyFields() (*log_masking.BodyFields, error) {
	return nil, nil
}

// MaskedHeaders is the Authorization header on this endpoint's path, whole. It carries the
// provider's ID token, whose claims name the person -- the email address among them -- and the log's
// own masking of the header, made for session tokens, would leave all of them but the subject
// readable.
func (e *Endpoint[T]) MaskedHeaders() []*http_context_extractor_config.MaskedHeader {
	return []*http_context_extractor_config.MaskedHeader{
		{Url: &schema.Url{Path: e.Path}, Headers: []string{"Authorization"}},
	}
}
