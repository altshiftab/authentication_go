// Package authorize_endpoint is the authorization endpoint (RFC 6749 section 3.1, OAuth 2.1): where
// a client sends the user to be asked whether it may act for them on a resource.
//
// The user is who their session says, through the sign-in the service already has -- someone with
// no session is sent to it, and back here after. What the client asks for is checked before anything
// is shown: a client the server does not know, or a redirect URI it does not have, is refused with a
// page and never redirected to, since sending the user to an address that is no client's would make
// the server an open redirector; anything else is sent back to the client as an OAuth error. What
// passes is held until the user answers the consent page.
//
// A client the service's operator answers for -- a login of its own signing in through this one --
// is not asked about: where it is registered with client.Client.SkipConsent and answered at an https
// address, the user is sent back to it with a code at once, and a line in the audit log says so.
//
// A request with the scope openid is an identity request: it asks who the user is, in an ID token,
// rather than access to a resource, and names none. Only a client registered for it
// (client.Client.Identity) may make one, at an endpoint given an identity store (Endpoint.Identities)
// to read the session's sign-in from. The ID token states what the session manager recorded of the
// sign-in, so a session that cannot vouch for its holder -- its sign-in recorded without its details,
// made before they were recorded; ended; or made under an address the account no longer has -- is
// sent to sign in again where the endpoint is given where (Endpoint.SignInUrl), and comes back here
// with a session whose sign-in is recorded. Otherwise, or where the sign-in is a minute old and still
// cannot vouch, the request is refused with login_required.
//
// A service that signs people in for its operator's logins without keeping accounts for them -- a
// central login vouching, to a tenant's own login, for that tenant's members -- names them through a
// resolver (Endpoint.Subjects). It is asked of an identity request from a client that skips consent,
// once the client, its address and the request have been checked, and before the session: someone
// the service has just signed in for this request is who the request is for, whatever session the
// browser still holds. Whom it names gets a code marked accountless, which the token endpoint
// redeems without looking for an account. Where it names no one, the session answers as it would
// without one, and a request with no session is sent to sign in as the authorizer sends it.
package authorize_endpoint

import (
	"context"
	"errors"
	"fmt"
	"github.com/altshiftab/authentication_go/pkg/log_options"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/altshiftab/authentication_go/pkg/log_masking"
	"github.com/altshiftab/authentication_go/pkg/oauth"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/client"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/endpoint/decision_endpoint"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/page"
	"github.com/altshiftab/authentication_go/pkg/pkce"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_token"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor/query_extractor_config"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/redirector/redirector_config"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	muxUtils "github.com/altshiftab/utils_go/pkg/http/mux/utils"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor/http_context_extractor_config"
	altshiftReflect "github.com/altshiftab/utils_go/pkg/reflect"
	"github.com/altshiftab/utils_go/pkg/schema"
	"github.com/altshiftab/utils_go/pkg/utils"
)

const (
	DefaultPath = "/oauth/authorize"
	// DefaultDecisionPath is where the consent page's answer is sent.
	DefaultDecisionPath = decision_endpoint.DefaultPath
	// RequestLifetime is how long the user has to answer the consent page.
	RequestLifetime = 5 * time.Minute
	// MaxNonceLength is the longest nonce an identity request may carry: a nonce is a value the
	// client checks, not a place to keep data, and it is held until the code is redeemed.
	MaxNonceLength = 512
	// FreshSignIn is how recent a sign-in is that is taken to be one the endpoint sent the user to
	// make: one that still cannot vouch for its holder records nothing, and is refused rather than
	// made again.
	FreshSignIn = time.Minute

	// locationHeaderName is where a redirect is sent.
	locationHeaderName = "Location"

	// errorInvalidScope is the error for a scope the client may not have (RFC 6749 section 4.1.2.1).
	errorInvalidScope = "invalid_scope"
	// errorAccessDenied is what a resolver's refusal that names no error is sent back as.
	errorAccessDenied = "access_denied"

	// parameterState is the parameter the client's state is sent back in.
	parameterState = "state"
)

type UrlInput struct {
	ResponseType        string `json:"response_type,omitzero"`
	ClientId            string `json:"client_id,omitzero"`
	RedirectUri         string `json:"redirect_uri,omitzero"`
	State               string `json:"state,omitzero"`
	CodeChallenge       string `json:"code_challenge,omitzero"`
	CodeChallengeMethod string `json:"code_challenge_method,omitzero"`
	Scope               string `json:"scope,omitzero"`
	Resource            string `json:"resource,omitzero"`
	// Nonce is an identity request's, which the ID token carries back (OpenID Connect Core section
	// 3.1.2.1).
	Nonce string `json:"nonce,omitzero"`
}

var urlInputParser = query_extractor.New[*UrlInput](query_extractor_config.WithAllowAdditionalParameters(true))

var _ log_masking.Masker = (*Endpoint)(nil)

// ClientResolver is how the endpoint knows a client.
type ClientResolver interface {
	Resolve(ctx context.Context, clientId string) (*client.Client, error)
}

// Subject is someone an identity request is answered for without an account of the service's own:
// someone the service has just signed in for a client that knows them, rather than for itself. See
// SubjectResolver.
type Subject struct {
	// Id is what the ID token names them by, its "sub": the client's own name for them, say.
	Id string
	// EmailAddress is the address they signed in by, which the ID token states where the client
	// asked for the scope email.
	EmailAddress string
	// MethodReferences are the methods they signed in by, as "amr" names them.
	MethodReferences []string
	// AuthenticatedAt is when they signed in.
	AuthenticatedAt time.Time
	// Headers go on the response that sends them back to the client: one expiring what the resolver
	// read, say, so that it answers one request alone.
	Headers []*muxResponse.HeaderEntry
}

// RefusalError is a resolver's refusal of a request, sent back to the client as an OAuth error.
type RefusalError struct {
	// ErrorCode is the OAuth error, as access_denied; access_denied where empty.
	ErrorCode   string
	Description string
}

func (r *RefusalError) Error() string {
	return "refused: " + r.ErrorCode + ": " + r.Description
}

// SubjectResolver names whom an identity request is for, where the service vouches for someone it has
// just signed in without an account of its own.
type SubjectResolver interface {
	// Subject is whom the request is for, or nil where the resolver knows of no one, the session then
	// answering the request as it would without a resolver. It is asked once the client, its
	// redirect URI and the request are checked, and only for an identity request of a client that
	// skips consent. A *RefusalError refuses the request to the client; any other error is the server's.
	Subject(ctx context.Context, request *http.Request, resolved *client.Client, input *UrlInput) (*Subject, error)
}

type Endpoint struct {
	*initialization_endpoint.Endpoint
	DecisionPath string
	// Identities is where the endpoint reads a session's sign-in from for an identity request; nil
	// refuses every identity request. Set it before Initialize.
	Identities oauth.IdentityStore
	// Subjects, where set, names whom an identity request is for before its session is asked; see
	// SubjectResolver. A request it answers needs no session, and one it does not is refused for
	// want of a session only once it has been asked: the authorizer's refusal is held until then.
	// It needs Identities beside it, which answer the requests it does not, and a store that keeps
	// accountless codes. Set it before Initialize.
	Subjects SubjectResolver
	// SignInUrl, where set, is where an identity request whose session cannot vouch for its holder
	// is sent to sign in again, with the request's own URL in its "redirect" parameter, as the
	// authorizer sends someone with no session. The sign-in there must make a new session even for
	// someone who has one. Unset, such a request is refused with login_required. Set it before
	// Initialize.
	SignInUrl *url.URL
	now       func() time.Time

	// Log is what the endpoint's audit lines carry beside their own fields; see New.
	Log *log_options.Config
}

// Initialize has the endpoint take the user from the authorizer -- which should send someone with no
// session to sign in -- know clients through the resolver, hold requests in the store, and allow
// tokens for the resources only. It may be given no resource where it answers identity requests
// alone, with Identities set.
func (e *Endpoint) Initialize(
	authorizer request_parser.RequestParser[*session_token.Token],
	issuer string,
	clients ClientResolver,
	store oauth.Store,
	resources []*oauth.Resource,
) error {
	if utils.IsNil(authorizer) {
		return altshiftErrors.NewWithTrace(nil_error.New("authorizer"))
	}
	if issuer == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("issuer"))
	}
	if utils.IsNil(clients) {
		return altshiftErrors.NewWithTrace(nil_error.New("client resolver"))
	}
	if utils.IsNil(store) {
		return altshiftErrors.NewWithTrace(nil_error.New("store"))
	}
	if len(resources) == 0 && utils.IsNil(e.Identities) {
		return altshiftErrors.NewWithTrace(empty_error.New("resources"))
	}
	// The requests the resolver answers are some of the identity requests; the rest are the
	// sessions'.
	if !utils.IsNil(e.Subjects) && utils.IsNil(e.Identities) {
		return altshiftErrors.NewWithTrace(nil_error.New("identity store"))
	}
	if e.now == nil {
		e.now = time.Now
	}

	if utils.IsNil(e.Subjects) {
		e.AuthenticationParser = adapter.New(authorizer)
	} else {
		e.AuthenticationParser = adapter.New(optionalSession(authorizer))
	}
	e.Handler = func(request *http.Request, _ []byte) (*muxResponse.Response, *response_error.ResponseError) {
		ctx := request.Context()

		sessionToken, noSession, responseError := e.session(ctx)
		if responseError != nil {
			return nil, responseError
		}
		input, responseError := muxUtils.GetServerNonZeroParsedRequestUrl[*UrlInput](ctx)
		if responseError != nil {
			return nil, responseError
		}

		// Who the client is, and where it may be sent, before anything is sent there.
		if input.ClientId == "" {
			return e.refusedPage(ctx, "The application did not say who it is.", "no client id")
		}
		resolved, err := clients.Resolve(ctx, input.ClientId)
		if err != nil {
			if errors.Is(err, altshiftErrors.ErrValidationError) {
				return e.refusedPage(ctx, "The application is not one this service knows.", "unknown client")
			}
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("client resolver resolve: %w", err))}
		}
		if resolved == nil {
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("client"))}
		}
		if !resolved.AllowsRedirectUri(input.RedirectUri) {
			return e.refusedPage(ctx, "The application asked to be answered at an address it does not have.", "redirect uri not registered")
		}

		refuse := func(errorCode string, description string) (*muxResponse.Response, *response_error.ResponseError) {
			slog.InfoContext(ctx, "An OAuth authorization request was refused.", e.Log.Attrs(
				e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_authorization", log_options.OutcomeFailure, ""),
				slog.Group("oauth",
					slog.String("error", errorCode),
					slog.String("error_description", description),
					slog.String("client_id", input.ClientId),
				),
			)...)
			return redirect(input.RedirectUri, issuer, map[string]string{
				"error": errorCode, "error_description": description, parameterState: input.State,
			})
		}

		if input.ResponseType != "code" {
			return refuse("unsupported_response_type", "Only the authorization code flow is supported.")
		}
		// No state is required: OAuth 2.1 has the challenge do what a state did against a forged
		// response, and one sent is returned as it came.
		if input.CodeChallengeMethod != pkce.MethodS256 || !pkce.ValidChallenge(input.CodeChallenge) {
			return refuse("invalid_request", "A PKCE challenge by S256 is required.")
		}

		scopes := strings.Fields(input.Scope)
		identityRequest := slices.Contains(scopes, oauth.ScopeOpenId)
		if identityRequest {
			if denial := e.identityRequestRefusal(resolved, input, scopes); denial != nil {
				return refuse(denial.errorCode, denial.description)
			}
			if !utils.IsNil(e.Subjects) && skipsConsent(resolved, input.RedirectUri) {
				subject, err := e.Subjects.Subject(ctx, request, resolved, input)
				if resolverRefusal, ok := errors.AsType[*RefusalError](err); ok && resolverRefusal != nil {
					// A refusal is one, whatever it fails to say: without an error code the client
					// would be sent back with neither a code nor an error (RFC 6749 section 4.1.2.1).
					errorCode := resolverRefusal.ErrorCode
					if errorCode == "" {
						errorCode = errorAccessDenied
					}
					return refuse(errorCode, resolverRefusal.Description)
				}
				if err != nil {
					return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("subject resolver subject: %w", err))}
				}
				if subject != nil {
					return e.answerSubject(ctx, issuer, store, resolved, input, scopes, subject)
				}
			}
		}
		// No one but the session's holder is left for the request to be for.
		if sessionToken == nil {
			if noSession == nil {
				return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token"))}
			}
			return nil, noSession
		}

		var (
			resourceName string
			resourceUrl  string
			identity     *oauth.Identity
			// accountEmailAddress is the address an identity request's consent page names.
			accountEmailAddress string
		)
		if identityRequest {
			var denial *refusal
			var err error
			identity, accountEmailAddress, denial, err = e.identity(ctx, sessionToken, input, scopes)
			if err != nil {
				return nil, &response_error.ResponseError{ServerError: err}
			}
			if denial != nil {
				if denial.signInAgain && e.SignInUrl != nil {
					return e.sendToSignIn(ctx, issuer, request.URL.RawQuery, input.ClientId)
				}
				return refuse(denial.errorCode, denial.description)
			}
		} else {
			resource := oauth.FindResource(resources, input.Resource)
			if resource == nil {
				return refuse("invalid_target", "The resource is not one this server issues tokens for.")
			}
			if len(scopes) == 0 {
				scopes = resource.Scopes
			}
			if !resource.AllowsScopes(scopes) {
				return refuse(errorInvalidScope, "The scope is not one the resource has.")
			}
			resourceName, resourceUrl = resource.Name, resource.Url
		}
		scope := strings.Join(scopes, " ")

		authorizationRequest := &oauth.AuthorizationRequest{
			AccountId:     sessionToken.SubjectId,
			ClientId:      resolved.Id,
			ClientName:    resolved.Name,
			RedirectUri:   input.RedirectUri,
			State:         input.State,
			CodeChallenge: input.CodeChallenge,
			Resource:      resourceUrl,
			Scope:         scope,
			ExpiresAt:     e.now().Add(RequestLifetime),
			Identity:      identity,
		}

		if skipsConsent(resolved, input.RedirectUri) {
			code, err := oauth.IssueAuthorizationCode(ctx, store, authorizationRequest, e.now())
			if err != nil {
				return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("issue authorization code: %w", err))}
			}

			slog.InfoContext(ctx, "An OAuth client the service answers for was authorized without asking the user.", e.Log.Attrs(
				e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_authorization", log_options.OutcomeSuccess, ""),
				slog.Group("user", slog.String("id", sessionToken.SubjectId)),
				slog.Group("oauth", oauthAttributes(resolved.Id, resourceUrl, scope, identity != nil, true)...),
			)...)

			return redirect(input.RedirectUri, issuer, map[string]string{"code": code, parameterState: input.State})
		}

		requestId, err := store.InsertAuthorizationRequest(ctx, authorizationRequest)
		if err != nil {
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("store insert authorization request: %w", err))}
		}

		consent := &page.Consent{
			ClientName:     resolved.Name,
			ClientId:       resolved.Id,
			SelfRegistered: resolved.SelfRegistered,
			RedirectUri:    input.RedirectUri,
			ResourceName:   resourceName,
			ResourceUrl:    resourceUrl,
			Scope:          scope,
			RequestId:      requestId,
			DecisionPath:   e.DecisionPath,
		}
		if identity != nil {
			consent.Identity = &page.IdentityConsent{
				EmailAddress:       accountEmailAddress,
				SharesEmailAddress: identity.EmailAddress != "",
			}
		}
		body, headers, err := page.RenderConsent(consent)
		if err != nil {
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("page render consent: %w", err))}
		}

		return &muxResponse.Response{Body: body, Headers: headers}, nil
	}

	e.Initialized = true

	return nil
}

// refusal is a request refused with an OAuth error, sent back to the client.
type refusal struct {
	errorCode   string
	description string
	// signInAgain is a refusal that signing in again would answer.
	signInAgain bool
}

// sendToSignIn sends the user to sign in again, to come back to the request.
func (e *Endpoint) sendToSignIn(ctx context.Context, issuer string, rawQuery string, clientId string) (*muxResponse.Response, *response_error.ResponseError) {
	if e.SignInUrl == nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("sign in url"))}
	}

	// Back to this endpoint where the metadata names it, at the issuer, with the request as it came.
	issuerUrl, err := url.Parse(issuer)
	if err != nil || issuerUrl == nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("url parse (issuer): %w", err), issuer)}
	}
	back := issuerUrl.JoinPath(e.Path)
	back.RawQuery = rawQuery

	signIn := *e.SignInUrl
	query := signIn.Query()
	query.Set(redirector_config.DefaultParameterName, back.String())
	signIn.RawQuery = query.Encode()

	slog.InfoContext(ctx, "An OAuth identity request was sent to sign in again.", e.Log.Attrs(
		e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_authorization", log_options.OutcomeFailure, ""),
		slog.Group("oauth", slog.String("error", "login_required"), slog.String("client_id", clientId), slog.Bool("sign_in_again", true)),
	)...)

	return &muxResponse.Response{
		StatusCode: http.StatusSeeOther,
		Headers: []*muxResponse.HeaderEntry{
			{Name: locationHeaderName, Value: signIn.String()},
			{Name: "Cache-Control", Value: "no-store", Overwrite: true},
		},
	}, nil
}

// isText says whether the value is text a client may send: valid UTF-8 without control characters,
// which neither a database column nor a JSON string takes as they are.
func isText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

// identityRequestRefusal is the refusal an identity request is answered with whoever it is for, or
// nil for one that may be answered.
func (e *Endpoint) identityRequestRefusal(resolved *client.Client, input *UrlInput, scopes []string) *refusal {
	if resolved == nil || input == nil {
		return &refusal{errorCode: "server_error", description: "The request could not be read."}
	}
	if utils.IsNil(e.Identities) {
		return &refusal{errorCode: errorInvalidScope, description: "This server tells no application who its users are."}
	}
	// A client registered for it beforehand alone; a self-registered client is held to that even
	// where something gave it the field.
	if !resolved.Identity || resolved.SelfRegistered {
		return &refusal{errorCode: errorInvalidScope, description: "The application may not ask who the user is."}
	}
	if input.Resource != "" {
		return &refusal{errorCode: "invalid_target", description: "A request with the scope openid names no resource."}
	}
	for _, scope := range scopes {
		if scope != oauth.ScopeOpenId && scope != oauth.ScopeEmail {
			return &refusal{errorCode: errorInvalidScope, description: "Only the scope email may be asked beside openid."}
		}
	}
	if len(input.Nonce) > MaxNonceLength {
		return &refusal{errorCode: "invalid_request", description: "The nonce is too long."}
	}
	if !isText(input.Nonce) {
		return &refusal{errorCode: "invalid_request", description: "The nonce is not text."}
	}

	return nil
}

// identity is what an identity request's ID token is to state of the session's holder, and the
// account's address, which its consent page names; or the refusal the request is answered with. The
// request is one identityRequestRefusal has passed.
func (e *Endpoint) identity(
	ctx context.Context,
	sessionToken *session_token.Token,
	input *UrlInput,
	scopes []string,
) (*oauth.Identity, string, *refusal, error) {
	if sessionToken == nil {
		return nil, "", nil, altshiftErrors.NewWithTrace(nil_error.New("session token"))
	}
	if input == nil {
		return nil, "", nil, altshiftErrors.NewWithTrace(nil_error.New("url input"))
	}
	if utils.IsNil(e.Identities) {
		return nil, "", nil, altshiftErrors.NewWithTrace(nil_error.New("identity store"))
	}

	signInAgain := &refusal{errorCode: "login_required", description: "The user must sign in again.", signInAgain: true}
	if sessionToken.AuthenticationId == "" {
		return nil, "", signInAgain, nil
	}
	authentication, err := e.Identities.ActiveAuthentication(ctx, sessionToken.SubjectId, sessionToken.AuthenticationId)
	if err != nil {
		if errors.Is(err, oauth.ErrNotFound) {
			return nil, "", signInAgain, nil
		}
		return nil, "", nil, altshiftErrors.New(
			fmt.Errorf("identity store active authentication: %w", err),
			sessionToken.SubjectId, sessionToken.AuthenticationId,
		)
	}
	if authentication == nil {
		return nil, "", nil, altshiftErrors.NewWithTrace(nil_error.New("authentication"))
	}
	if authentication.AuthenticatedAt.IsZero() {
		return nil, "", nil, altshiftErrors.NewWithTrace(empty_error.New("authenticated at"))
	}
	// A sign-in recorded without its details states nothing to vouch for, and one made under an
	// address the account no longer has vouches for an address that is no longer the account's. A
	// fresh one is the sign-in the user was sent to make, and the service records nothing of it.
	if authentication.EmailAddress == "" ||
		len(authentication.MethodReferences) == 0 ||
		!strings.EqualFold(authentication.EmailAddress, authentication.AccountEmailAddress) {
		if e.now().Sub(authentication.AuthenticatedAt) < FreshSignIn {
			return nil, "", &refusal{errorCode: "login_required", description: "The user's sign-in cannot be vouched for."}, nil
		}
		return nil, "", signInAgain, nil
	}

	identity := &oauth.Identity{
		Nonce:            input.Nonce,
		MethodReferences: slices.Clone(authentication.MethodReferences),
		AuthenticatedAt:  authentication.AuthenticatedAt,
	}
	if slices.Contains(scopes, oauth.ScopeEmail) {
		identity.EmailAddress = authentication.AccountEmailAddress
	}

	return identity, authentication.AccountEmailAddress, nil, nil
}

// sessionOutcome is what the authorizer made of a request at an endpoint with a resolver: the
// session, or the authorizer's refusal, held until the resolver has named no one.
type sessionOutcome struct {
	token   *session_token.Token
	refusal *response_error.ResponseError
}

// GetUser is the user the request log names, as the session names them; none without a session.
func (o *sessionOutcome) GetUser() *schema.User {
	if o == nil || o.token == nil {
		return nil
	}
	return o.token.GetUser()
}

// optionalSession is the authorizer, its refusal held rather than sent. A fault is sent all the same:
// it is the server's, whoever the request is for.
func optionalSession(authorizer request_parser.RequestParser[*session_token.Token]) request_parser.RequestParser[*sessionOutcome] {
	return request_parser.New(func(request *http.Request) (*sessionOutcome, *response_error.ResponseError) {
		token, refusal := authorizer.Parse(request)
		if refusal != nil {
			if refusal.ServerError != nil {
				return nil, refusal
			}
			return &sessionOutcome{refusal: refusal}, nil
		}
		if token == nil {
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token"))}
		}
		return &sessionOutcome{token: token}, nil
	})
}

// session is the request's session, or, at an endpoint with a resolver, the authorizer's refusal of
// it.
func (e *Endpoint) session(ctx context.Context) (*session_token.Token, *response_error.ResponseError, *response_error.ResponseError) {
	if utils.IsNil(e.Subjects) {
		sessionToken, responseError := muxUtils.GetServerNonZeroParsedRequestAuthentication[*session_token.Token](ctx)
		return sessionToken, nil, responseError
	}

	outcome, responseError := muxUtils.GetServerNonZeroParsedRequestAuthentication[*sessionOutcome](ctx)
	if responseError != nil {
		return nil, nil, responseError
	}
	if outcome.token == nil && outcome.refusal == nil {
		return nil, nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token"))}
	}
	return outcome.token, outcome.refusal, nil
}

// answerSubject sends the user back to the client with an accountless code for whom the resolver
// named.
func (e *Endpoint) answerSubject(
	ctx context.Context,
	issuer string,
	store oauth.Store,
	resolved *client.Client,
	input *UrlInput,
	scopes []string,
	subject *Subject,
) (*muxResponse.Response, *response_error.ResponseError) {
	// An ID token names whom it is for, and states how and when they signed in.
	switch {
	case subject.Id == "":
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(empty_error.New("subject id"))}
	case len(subject.MethodReferences) == 0:
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(empty_error.New("subject method references"))}
	case subject.AuthenticatedAt.IsZero():
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(empty_error.New("subject authenticated at"))}
	}

	identity := &oauth.Identity{
		Nonce:            input.Nonce,
		MethodReferences: slices.Clone(subject.MethodReferences),
		AuthenticatedAt:  subject.AuthenticatedAt,
	}
	if slices.Contains(scopes, oauth.ScopeEmail) {
		if subject.EmailAddress == "" {
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(empty_error.New("subject email address"))}
		}
		identity.EmailAddress = subject.EmailAddress
	}
	scope := strings.Join(scopes, " ")

	now := e.now()
	code, err := oauth.IssueAuthorizationCode(ctx, store, &oauth.AuthorizationRequest{
		AccountId:     subject.Id,
		ClientId:      resolved.Id,
		ClientName:    resolved.Name,
		RedirectUri:   input.RedirectUri,
		State:         input.State,
		CodeChallenge: input.CodeChallenge,
		Scope:         scope,
		ExpiresAt:     now.Add(RequestLifetime),
		Identity:      identity,
		Accountless:   true,
	}, now)
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("issue authorization code: %w", err))}
	}

	// The request log names them as it names a session's holder, by the id the token names them by.
	if httpContext, ok := ctx.Value(muxPkg.MuxHttpContextContextKey).(*altshiftHttpTypes.HttpContext); ok && httpContext != nil {
		httpContext.User = &schema.User{Id: subject.Id}
	}
	slog.InfoContext(ctx, "An OAuth client the service answers for was authorized without asking the user.", e.Log.Attrs(
		e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_authorization", log_options.OutcomeSuccess, ""),
		slog.Group("user", slog.String("id", subject.Id)),
		slog.Group("oauth", append(oauthAttributes(resolved.Id, "", scope, true, true), slog.Bool("accountless", true))...),
	)...)

	response, responseError := redirect(input.RedirectUri, issuer, map[string]string{"code": code, parameterState: input.State})
	if responseError != nil {
		return nil, responseError
	}
	if response == nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("response"))}
	}
	response.Headers = append(response.Headers, subject.Headers...)

	return response, nil
}

// oauthAttributes are an authorization's audit fields: the resource where it is for one, and
// whether it is an identity request.
func oauthAttributes(clientId string, resourceUrl string, scope string, identity bool, consentSkipped bool) []any {
	attributes := []any{slog.String("client_id", clientId)}
	if resourceUrl != "" {
		attributes = append(attributes, slog.String("resource", resourceUrl))
	}
	attributes = append(attributes, slog.String("scope", scope))
	if identity {
		attributes = append(attributes, slog.Bool("identity", true))
	}
	if consentSkipped {
		attributes = append(attributes, slog.Bool("consent_skipped", true))
	}
	return attributes
}

// skipsConsent says whether the user is sent back to the client without being asked: a client
// registered to skip it, that did not register itself, answered at an https address. See
// client.Client.SkipConsent.
func skipsConsent(resolved *client.Client, redirectUri string) bool {
	if resolved == nil || !resolved.SkipConsent || resolved.SelfRegistered {
		return false
	}

	parsed, err := url.Parse(redirectUri)
	if err != nil || parsed == nil {
		return false
	}

	return parsed.Scheme == "https" && parsed.Host != ""
}

// refusedPage refuses a request that cannot be sent back to its client.
func (e *Endpoint) refusedPage(ctx context.Context, detail string, reason string) (*muxResponse.Response, *response_error.ResponseError) {
	slog.InfoContext(ctx, "An OAuth authorization request was refused.", e.Log.Attrs(
		e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_authorization", log_options.OutcomeFailure, ""),
		slog.Group("oauth", slog.String("error", reason)),
	)...)

	body, headers, err := page.RenderMessage("The application's request was refused", detail)
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("page render message: %w", err))}
	}
	return &muxResponse.Response{StatusCode: http.StatusBadRequest, Body: body, Headers: headers}, nil
}

// redirect sends the user back to the client with the response's parameters.
func redirect(redirectUri string, issuer string, parameters map[string]string) (*muxResponse.Response, *response_error.ResponseError) {
	location, err := oauth.AuthorizationResponseUrl(redirectUri, issuer, parameters)
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("authorization response url: %w", err))}
	}
	return &muxResponse.Response{
		StatusCode: http.StatusSeeOther,
		Headers: []*muxResponse.HeaderEntry{
			{Name: locationHeaderName, Value: location},
			{Name: "Cache-Control", Value: "no-store", Overwrite: true},
		},
	}, nil
}

// MaskedUrlParams is what of the request's URL the log masks: the state and the nonce the client
// will hold the answer to. A login signing in through this one derives its nonce from its code
// verifier, and the access log writes the URL of every request.
func (e *Endpoint) MaskedUrlParams() []*schema.Url {
	return []*schema.Url{{Path: e.Path, Query: "state&nonce"}}
}

// MaskedBodyFields is nothing: the request has no body.
func (e *Endpoint) MaskedBodyFields() (*log_masking.BodyFields, error) {
	return nil, nil
}

// MaskedHeaders is the response's Location, which carries the authorization code to a client the
// user is not asked about.
func (e *Endpoint) MaskedHeaders() []*http_context_extractor_config.MaskedHeader {
	return []*http_context_extractor_config.MaskedHeader{{Url: &schema.Url{Path: e.Path}, Headers: []string{locationHeaderName}}}
}

// New makes the endpoint. Its options are log_options' own, there being nothing else about the
// endpoint to configure before it is initialized.
func New(options ...log_options.Option) *Endpoint {
	return &Endpoint{
		Log: log_options.New(options...),
		Endpoint: &initialization_endpoint.Endpoint{
			Endpoint: &endpoint.Endpoint{
				Path:      DefaultPath,
				Method:    http.MethodGet,
				UrlParser: adapter.New(urlInputParser),
				Hint: &endpoint.Hint{
					InputType:         altshiftReflect.TypeOf[UrlInput](),
					OutputContentType: "text/html",
				},
			},
		},
		DecisionPath: DefaultDecisionPath,
	}
}
