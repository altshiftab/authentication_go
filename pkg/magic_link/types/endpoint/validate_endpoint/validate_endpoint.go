package validate_endpoint

import (
	"context"
	"crypto/sha256"
	stdErrors "errors"
	"fmt"
	"github.com/altshiftab/authentication_go/pkg/log_options"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/altshiftab/authentication_go/pkg/log_masking"
	"github.com/altshiftab/authentication_go/pkg/magic_link/types/endpoint/validate_endpoint/validate_endpoint_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/authentication_method"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager"
	altshiftCryptoInterfaces "github.com/altshiftab/utils_go/pkg/crypto/interfaces"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/missing_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	processorPkg "github.com/altshiftab/utils_go/pkg/http/mux/types/processor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	muxUtils "github.com/altshiftab/utils_go/pkg/http/mux/utils"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor/http_context_extractor_config"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
	jwtErrors "github.com/altshiftab/utils_go/pkg/json/jose/jwt/errors"
	authenticatorPkg "github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/authenticator"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/authenticator/authenticator_config"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/registered_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/validator/registered_claims_validator"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/validator/setting"
	altshiftReflect "github.com/altshiftab/utils_go/pkg/reflect"
	"github.com/altshiftab/utils_go/pkg/schema"
	"github.com/altshiftab/utils_go/pkg/utils"
)

type UrlInput struct {
	Token string `json:"token"`
}

type VerifiedToken struct {
	EmailAddress string
	NonceHash    [sha256.Size]byte
	RedirectUrl  string
}

func MakeVerifyProcessor(authenticator *authenticatorPkg.Authenticator) processorPkg.Processor[*VerifiedToken, *UrlInput] {
	return processorPkg.New(func(ctx context.Context, input *UrlInput) (*VerifiedToken, *response_error.ResponseError) {
		if input == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("url input")),
			}
		}

		tokenString := input.Token
		if tokenString == "" {
			return nil, &response_error.ResponseError{
				ProblemDetail: problem_detail.New(
					http.StatusBadRequest,
					problem_detail_config.WithDetail("The token is empty."),
				),
			}
		}

		authenticatedToken, err := authenticator.Authenticate(ctx, tokenString)
		if err != nil {
			wrappedErr := altshiftErrors.New(fmt.Errorf("authenticator authenticate: %w", err))

			if stdErrors.Is(err, jwtErrors.ErrExpExpired) {
				return nil, &response_error.ResponseError{
					ClientError: wrappedErr,
					ProblemDetail: problem_detail.New(
						http.StatusBadRequest,
						problem_detail_config.WithDetail("The token has expired."),
					),
				}
			}

			if missingErr, ok := stdErrors.AsType[*missing_error.Error](err); ok {
				return nil, &response_error.ResponseError{
					ClientError: wrappedErr,
					ProblemDetail: problem_detail.New(
						http.StatusBadRequest,
						problem_detail_config.WithDetail(fmt.Sprintf("The token %s claim is missing.", missingErr.Field)),
					),
				}
			}

			if stdErrors.Is(err, altshiftErrors.ErrParseError) || stdErrors.Is(err, altshiftErrors.ErrVerificationError) || stdErrors.Is(err, altshiftErrors.ErrValidationError) {
				return nil, &response_error.ResponseError{
					ClientError: wrappedErr,
					ProblemDetail: problem_detail.New(
						http.StatusBadRequest,
						problem_detail_config.WithDetail("The token is invalid."),
					),
				}
			}

			return nil, &response_error.ResponseError{ServerError: wrappedErr}
		}
		if authenticatedToken == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("authenticated token")),
			}
		}

		claims, err := registered_claims.New(authenticatedToken.Payload)
		if err != nil {
			return nil, &response_error.ResponseError{
				ClientError: altshiftErrors.New(fmt.Errorf("registered claims new: %w", err)),
				ProblemDetail: problem_detail.New(
					http.StatusBadRequest,
					problem_detail_config.WithDetail("The token claims are malformed."),
				),
			}
		}
		if claims == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("registered claims")),
			}
		}

		emailAddress := claims.Subject
		if emailAddress == "" {
			return nil, &response_error.ResponseError{
				ClientError: altshiftErrors.NewWithTrace(empty_error.New("token sub claim")),
				ProblemDetail: problem_detail.New(
					http.StatusBadRequest,
					problem_detail_config.WithDetail("The token sub claim is empty."),
				),
			}
		}

		nonce := claims.Id
		if nonce == "" {
			return nil, &response_error.ResponseError{
				ClientError: altshiftErrors.NewWithTrace(empty_error.New("token jti claim")),
				ProblemDetail: problem_detail.New(
					http.StatusBadRequest,
					problem_detail_config.WithDetail("The token jti claim is empty."),
				),
			}
		}

		var redirectUrl string
		if v, ok := authenticatedToken.Payload["redirect"]; ok && v != nil {
			converted, err := utils.Convert[string](v)
			if err != nil {
				return nil, &response_error.ResponseError{
					ClientError: altshiftErrors.New(fmt.Errorf("convert (redirect): %w", err), v),
					ProblemDetail: problem_detail.New(
						http.StatusBadRequest,
						problem_detail_config.WithDetail("The token redirect claim is invalid."),
					),
				}
			}
			redirectUrl = converted
		}

		return &VerifiedToken{
			EmailAddress: emailAddress,
			NonceHash:    sha256.Sum256([]byte(nonce)),
			RedirectUrl:  redirectUrl,
		}, nil
	})
}

type Endpoint struct {
	*initialization_endpoint.Endpoint

	// Log is what the sign-in's line and the request log say about the person signing in, and what
	// the service adds to them; see validate_endpoint_config.WithLog.
	Log *log_options.Config
}

func (e *Endpoint) Initialize(
	verifier altshiftCryptoInterfaces.NamedVerifier,
	sessionManager *session_manager.Manager,
	redirectUrl *url.URL,
) error {
	if utils.IsNil(verifier) {
		return altshiftErrors.NewWithTrace(nil_error.New("verifier"))
	}

	if sessionManager == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("session manager"))
	}

	if redirectUrl == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("redirect url"))
	}

	redirectUrlString := redirectUrl.String()
	if redirectUrlString == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("redirect url"))
	}

	e.UrlParser = adapter.New(
		request_parser.NewWithProcessor(
			query_extractor.New[*UrlInput](),
			MakeVerifyProcessor(
				authenticatorPkg.New(
					authenticator_config.WithSignatureVerifier(verifier),
					authenticator_config.WithClaimsValidator(
						&registered_claims_validator.Validator{
							Settings: map[string]setting.Setting{
								"sub": setting.Required,
								"jti": setting.Required,
								"exp": setting.Required,
							},
						},
					),
				),
			),
		),
	)

	e.Handler = func(request *http.Request, _ []byte) (*muxResponse.Response, *response_error.ResponseError) {
		ctx := request.Context()

		verifiedToken, responseError := muxUtils.GetServerNonZeroParsedRequestUrl[*VerifiedToken](ctx)
		if responseError != nil {
			return nil, responseError
		}

		nonceHash := verifiedToken.NonceHash

		emailAddress := verifiedToken.EmailAddress

		// Resolved before the session is created, so that a refusal from the session manager -- an
		// address with no account, a locked account -- is attributed to the same user as a success.
		// Attached to the HTTP context rather than to one message, so it reaches the request log
		// too: this is the request that authenticates the user, and without it the account is not
		// named until the redirect that follows, on the strength of the cookie this one set.
		if httpContext, ok := ctx.Value(muxPkg.MuxHttpContextContextKey).(*altshiftHttpTypes.HttpContext); ok && httpContext != nil {
			httpContext.User = e.Log.User("", emailAddress)
		}

		location := redirectUrlString
		if verifiedToken.RedirectUrl != "" {
			location = verifiedToken.RedirectUrl
		}

		sessionCtx, outcome := session_manager.ContextWithSignInOutcome(session_manager.ContextWithReturnUrl(ctx, location))
		response, responseError := sessionManager.CreateSession(
			sessionCtx,
			authentication_method.MagicLink,
			emailAddress,
			nonceHash[:],
		)
		if responseError != nil {
			return nil, responseError
		}
		if response == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("response")),
			}
		}

		// Only once the sign-in has been answered: a refused link -- reused, or naming no account -- is
		// logged as the client error it is, and must not also be recorded as a sign-in.
		// A message of its own rather than the identity provider's: no provider authenticated
		// anyone here, and the two say different things about what was proved. A magic link proves
		// possession of a mailbox, with no second factor, no organization and no authentication
		// context to state -- so the line carries the address the link was issued to, named as the
		// service says, and claims nothing further. The user carries no id: the provider subject that
		// names one on an SSO sign-in has no counterpart here. A sign-in answered by the hook for an
		// address with no account made no session and found no account, and is told apart by its
		// action and message.
		action, message := "magic_link_sign_in", "A magic link authenticated a user."
		if outcome.Accountless {
			action, message = "magic_link_accountless_sign_in", "A magic link authenticated a user with no account, whom the service vouches for without a session."
		}
		logAttributes := []any{
			e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, action, log_options.OutcomeSuccess, ""),
		}
		if userAttributes := e.Log.UserAttrs("", emailAddress); len(userAttributes) != 0 {
			logAttributes = append(logAttributes, slog.Group("user", userAttributes...))
		}
		slog.InfoContext(ctx, message, e.Log.Attrs(logAttributes...)...)

		response.StatusCode = http.StatusSeeOther
		response.Headers = append(
			response.Headers,
			&muxResponse.HeaderEntry{Name: "Location", Value: location},
		)

		return response, nil
	}

	e.Initialized = true

	return nil
}

func New(options ...validate_endpoint_config.Option) *Endpoint {
	config := validate_endpoint_config.New(options...)
	return &Endpoint{
		Endpoint: &initialization_endpoint.Endpoint{
			Endpoint: &endpoint.Endpoint{
				Path:   config.Path,
				Method: http.MethodPost,
				Public: true,
				Hint: &endpoint.Hint{
					UrlInputType: altshiftReflect.TypeOf[UrlInput](),
				},
			},
		},
		Log: config.Log,
	}
}

// MaskedUrlParams is what of this endpoint's URL the log masks: the magic link's token, which signs
// the holder in, and the access log writes the URL of every request.
func (e *Endpoint) MaskedUrlParams() []*schema.Url {
	return []*schema.Url{{Path: e.Path, Query: "token"}}
}

// MaskedBodyFields is nothing: the endpoint's requests carry no body, and it exchanges nothing with
// another service.
func (e *Endpoint) MaskedBodyFields() (*log_masking.BodyFields, error) {
	return nil, nil
}

// MaskedHeaders is empty: nothing in this endpoint's request headers needs more than the log's own
// masking.
func (e *Endpoint) MaskedHeaders() []*http_context_extractor_config.MaskedHeader {
	return nil
}
