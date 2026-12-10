package generate_endpoint

import (
	"context"
	"encoding/json/v2"
	stdErrors "errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/altshiftab/authentication_go/pkg/log_options"
	"github.com/altshiftab/authentication_go/pkg/redirect_allowance"
	"github.com/altshiftab/authentication_go/pkg/redirect_scheme"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager"

	"github.com/altshiftab/authentication_go/pkg/log_masking"
	"github.com/altshiftab/authentication_go/pkg/magic_link/types/endpoint/generate_endpoint/generate_endpoint_config"
	"github.com/altshiftab/authentication_go/pkg/magic_link/types/mail_sender"
	altshiftCryptoInterfaces "github.com/altshiftab/utils_go/pkg/crypto/interfaces"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader/body_setting"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_parser"
	bodyParserAdapter "github.com/altshiftab/utils_go/pkg/http/mux/types/body_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_parser/json_body_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	processorPkg "github.com/altshiftab/utils_go/pkg/http/mux/types/processor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/url_allower"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/url_allower/url_allower_config"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	muxUtils "github.com/altshiftab/utils_go/pkg/http/mux/utils"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/accept_language"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor/http_context_extractor_config"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/registered_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/numeric_date"
	altshiftJwtToken "github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token"
	altshiftMail "github.com/altshiftab/utils_go/pkg/mail"
	"github.com/altshiftab/utils_go/pkg/mail/types/message"
	"github.com/altshiftab/utils_go/pkg/mail/types/message/message_config"
	altshiftReflect "github.com/altshiftab/utils_go/pkg/reflect"
	"github.com/altshiftab/utils_go/pkg/schema"
	"github.com/altshiftab/utils_go/pkg/utils"
)

type BodyInput struct {
	EmailAddress string `json:"email_address" jsonschema:"email_address,format:email"`
	RedirectUrl  string `json:"redirect,omitzero" jsonschema:"redirect,optional,format:uri"`
}

type ParsedBodyInput struct {
	EmailAddress *mail.Address
	RedirectUrl  *url.URL
}

// makeBodyProcessor reads the body, holding a redirect to allowance: an https URL, or an http one
// on this machine where the service is run on it, at a host the allowance allows.
func makeBodyProcessor(allowance *url_allower_config.Config) processorPkg.Processor[*ParsedBodyInput, *BodyInput] {
	return processorPkg.New(func(_ context.Context, input *BodyInput) (*ParsedBodyInput, *response_error.ResponseError) {
		if input == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("body input")),
			}
		}

		emailAddressString := strings.ToLower(strings.TrimSpace(input.EmailAddress))
		if emailAddressString == "" {
			return nil, &response_error.ResponseError{
				ProblemDetail: problem_detail.New(
					http.StatusUnprocessableEntity,
					problem_detail_config.WithDetail("The email address is empty."),
				),
			}
		}

		if err := altshiftMail.ValidateAddress(emailAddressString); err != nil {
			if stdErrors.Is(err, altshiftErrors.ErrValidationError) {
				return nil, &response_error.ResponseError{
					// Not the cause: net/mail's message quotes what was typed, and the
					// validation names it whole. As likely as not it is no address at all.
					ClientError: altshiftErrors.NewWithTrace(fmt.Errorf("validate address: %w", altshiftErrors.ErrValidationError)),
					ProblemDetail: problem_detail.New(
						http.StatusUnprocessableEntity,
						problem_detail_config.WithDetail("The email address is invalid."),
					),
				}
			}
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("validate address (%T): %w", err, errUnreadableAddress)),
			}
		}

		emailAddress, err := mail.ParseAddress(emailAddressString)
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("mail parse address (%T): %w", err, errUnreadableAddress)),
			}
		}

		var redirectUrl *url.URL
		if rawRedirect := strings.TrimSpace(input.RedirectUrl); rawRedirect != "" {
			parsedRedirect, err := url.Parse(rawRedirect)
			if err != nil {
				return nil, &response_error.ResponseError{
					ClientError: altshiftErrors.New(fmt.Errorf("url parse (redirect): %w", err), rawRedirect),
					ProblemDetail: problem_detail.New(
						http.StatusUnprocessableEntity,
						problem_detail_config.WithDetail("The redirect URL is malformed."),
					),
				}
			}

			// The link sends whoever follows it on to the redirect once signed in, so it is held to
			// what a sign-in's start holds it to: a host alone says nothing of the scheme, and a
			// plain http address is anyone's on the way there to answer.
			if !redirect_scheme.Allowed(parsedRedirect, allowance.AllowLocalhost) {
				return nil, &response_error.ResponseError{
					ClientError: altshiftErrors.NewWithTrace(
						fmt.Errorf("%w: redirect url scheme", altshiftErrors.ErrValidationError),
						parsedRedirect.Scheme,
					),
					ProblemDetail: problem_detail.New(
						http.StatusUnprocessableEntity,
						problem_detail_config.WithDetail("The redirect URL must be an https URL."),
					),
				}
			}

			hostname := parsedRedirect.Hostname()
			if refusal := url_allower.Validate(parsedRedirect, allowance); refusal != nil {
				if refusal.ServerError != nil {
					return nil, refusal
				}
				return nil, &response_error.ResponseError{
					ClientError: altshiftErrors.NewWithTrace(errDisallowedRedirectHostname, hostname),
					ProblemDetail: problem_detail.New(
						http.StatusUnprocessableEntity,
						problem_detail_config.WithDetail("The redirect URL hostname is not allowed."),
					),
				}
			}

			redirectUrl = parsedRedirect
		}

		return &ParsedBodyInput{EmailAddress: emailAddress, RedirectUrl: redirectUrl}, nil
	})
}

// errUnreadableAddress stands in for an address error's own, whose message quotes what was typed:
// only its type is kept, beside this.
var errUnreadableAddress = stdErrors.New("the address could not be read")

// errDisallowedRedirectHostname is a redirect to a host the endpoint does not allow; the hostname is
// its value.
var errDisallowedRedirectHostname = stdErrors.New("disallowed redirect hostname")

type Endpoint struct {
	*initialization_endpoint.Endpoint
	LinkExpiration     time.Duration
	SubjectBuilder     generate_endpoint_config.SubjectBuilder
	ReplyToAddresses   []*mail.Address
	MessageBuilder     generate_endpoint_config.MessageBuilder
	AccountChecker     generate_endpoint_config.AccountChecker
	MinResponseLatency time.Duration

	// AllowedRedirectHosts and AllowedRedirectDomains, where either is set, are where a link may send
	// whoever follows it, in place of every host of the domain the endpoint is initialized with: the
	// hosts exactly, and the domains with every name under them; see
	// generate_endpoint_config.WithAllowedRedirectHosts.
	AllowedRedirectHosts   []string
	AllowedRedirectDomains []string
	// RestrictRedirectHosts has Initialize refuse an endpoint naming no AllowedRedirectHosts or
	// AllowedRedirectDomains, rather than take it to allow every host of the domain.
	RestrictRedirectHosts bool

	// Log is what the request log says about the address a link is asked for; see
	// generate_endpoint_config.WithLog.
	Log *log_options.Config

	makeNonce func() string
}

func (e *Endpoint) Initialize(
	mailSender mail_sender.Sender,
	signer altshiftCryptoInterfaces.NamedSigner,
	fromAddress *mail.Address,
	linkBaseUrl *url.URL,
	domain string,
) error {
	if utils.IsNil(mailSender) {
		return altshiftErrors.NewWithTrace(nil_error.New("mail sender"))
	}

	if utils.IsNil(signer) {
		return altshiftErrors.NewWithTrace(nil_error.New("signer"))
	}

	if fromAddress == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("from address"))
	}

	if linkBaseUrl == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("link base url"))
	}

	if domain == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("domain"))
	}

	if e.MessageBuilder == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("message builder"))
	}

	if e.makeNonce == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("make nonce"))
	}

	if e.SubjectBuilder == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("subject builder"))
	}

	if e.AccountChecker == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("account checker"))
	}

	allowance, err := redirect_allowance.Options(
		domain,
		e.AllowedRedirectHosts,
		e.AllowedRedirectDomains,
		e.RestrictRedirectHosts,
	)
	if err != nil {
		return fmt.Errorf("redirect allowance options: %w", err)
	}

	e.BodyLoader.Parser = bodyParserAdapter.New(
		body_parser.NewWithProcessor(
			json_body_parser.New[*BodyInput](),
			makeBodyProcessor(url_allower_config.New(allowance...)),
		),
	)

	e.Handler = func(request *http.Request, _ []byte) (*muxResponse.Response, *response_error.ResponseError) {
		ctx := request.Context()

		body, responseError := muxUtils.GetServerNonZeroParsedRequestBody[*ParsedBodyInput](ctx)
		if responseError != nil {
			return nil, responseError
		}

		if e.MinResponseLatency > 0 {
			startTime := time.Now()
			defer func() {
				if remaining := e.MinResponseLatency - time.Since(startTime); remaining > 0 {
					select {
					case <-time.After(remaining):
					case <-ctx.Done():
					}
				}
			}()
		}

		toAddress := body.EmailAddress

		// For an address with an account and one without alike: how many links are asked for, for
		// which addresses and from where, is what shows the endpoint being abused, and an address
		// with no account is still one someone may ask about. Named as the service says, and marked
		// unverified: it is whatever the request typed, which nothing has yet shown to be anyone's.
		if httpContext, ok := ctx.Value(muxPkg.MuxHttpContextContextKey).(*altshiftHttpTypes.HttpContext); ok && httpContext != nil {
			if user := e.Log.User("", toAddress.Address); user.Hash != "" || user.Email != "" {
				user.Unverified = true
				httpContext.User = user
			}
		}

		// Where the link sends them, for an address with no account to be judged knowing it; see
		// session_manager.ReturnUrlFromContext. A link that names none goes where the validate
		// endpoint sends one by default, which this endpoint does not know.
		checkCtx := ctx
		if body.RedirectUrl != nil {
			checkCtx = session_manager.ContextWithReturnUrl(ctx, body.RedirectUrl.String())
		}
		accountExists, err := e.AccountChecker(checkCtx, toAddress.Address)
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.New(fmt.Errorf("account checker: %w", err)),
			}
		}
		if !accountExists {
			return nil, nil
		}

		nonce := e.makeNonce()
		if nonce == "" {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(empty_error.New("nonce")),
			}
		}

		now := time.Now()
		expiresAt := now.Add(e.LinkExpiration)

		claims := &registered_claims.Claims{
			Id:        nonce,
			Subject:   toAddress.Address,
			IssuedAt:  numeric_date.New(now),
			ExpiresAt: numeric_date.New(expiresAt),
		}
		claimsData, err := json.Marshal(claims)
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (claims): %w", err)),
			}
		}
		var payload map[string]any
		if err := json.Unmarshal(claimsData, &payload); err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("json unmarshal (claims data): %w", err), claimsData),
			}
		}
		if body.RedirectUrl != nil {
			payload["redirect"] = body.RedirectUrl.String()
		}

		token := &altshiftJwtToken.Token{Payload: payload}
		tokenString, err := token.Encode(signer)
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("token encode: %w", err)),
			}
		}

		linkUrl := *linkBaseUrl
		query := linkUrl.Query()
		query.Set("token", tokenString)
		linkUrl.RawQuery = query.Encode()

		var acceptLanguage *altshiftHttpTypes.AcceptLanguage
		if raw := strings.TrimSpace(request.Header.Get("Accept-Language")); raw != "" {
			parsed, parseErr := accept_language.Parse([]byte(raw))
			if parseErr == nil {
				acceptLanguage = parsed
			}
		}

		messageBody, err := e.MessageBuilder(toAddress, &linkUrl, expiresAt, acceptLanguage)
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("message builder: %w", err)),
			}
		}
		if messageBody == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("message body")),
			}
		}

		var messageOptions []message_config.Option
		if len(e.ReplyToAddresses) > 0 {
			messageOptions = append(messageOptions, message_config.WithReplyTo(e.ReplyToAddresses))
		}

		subject := e.SubjectBuilder(acceptLanguage)

		msg, err := message.New(fromAddress, []*mail.Address{toAddress}, subject, messageBody, messageOptions...)
		if err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("message new: %w", err)),
			}
		}

		if err := mailSender.SendMessage(ctx, msg); err != nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.New(fmt.Errorf("mail sender send message: %w", err)),
			}
		}

		return nil, nil
	}

	e.Initialized = true

	return nil
}

func New(options ...generate_endpoint_config.Option) *Endpoint {
	config := generate_endpoint_config.New(options...)
	return &Endpoint{
		Endpoint: &initialization_endpoint.Endpoint{
			Endpoint: &endpoint.Endpoint{
				Path:      config.Path,
				Method:    http.MethodPost,
				UrlParser: adapter.New(query_extractor.Empty),
				Public:    true,
				BodyLoader: &body_loader.Loader{
					Setting:     body_setting.Required,
					ContentType: "application/json",
					MaxBytes:    config.MaxBytes,
				},
				Hint: &endpoint.Hint{
					InputType: altshiftReflect.TypeOf[BodyInput](),
				},
			},
		},
		LinkExpiration:         config.LinkExpiration,
		SubjectBuilder:         config.SubjectBuilder,
		ReplyToAddresses:       config.ReplyToAddresses,
		MessageBuilder:         config.MessageBuilder,
		AccountChecker:         config.AccountChecker,
		MinResponseLatency:     config.MinResponseLatency,
		AllowedRedirectHosts:   slices.Clone(config.AllowedRedirectHosts),
		AllowedRedirectDomains: slices.Clone(config.AllowedRedirectDomains),
		RestrictRedirectHosts:  config.RestrictRedirectHosts,
		Log:                    config.Log,
		makeNonce:              config.MakeNonce,
	}
}

// MaskedUrlParams is empty: the address is asked for in the body, not the URL.
func (e *Endpoint) MaskedUrlParams() []*schema.Url {
	return nil
}

// MaskedBodyFields is the address typed into the form, in this endpoint's request's body, which the
// log writes with every request, whether the address has an account or not, and whether it is an
// address at all -- something else typed into the field is as likely. The rest of the body is
// written out as it was sent, a member the form does not have included.
func (e *Endpoint) MaskedBodyFields() (*log_masking.BodyFields, error) {
	return &log_masking.BodyFields{
		Request: []*http_context_extractor_config.MaskedBodyFields{
			{Url: &schema.Url{Path: e.Path}, Fields: []string{"email_address"}},
		},
	}, nil
}

// MaskedHeaders is empty: nothing in this endpoint's request headers needs more than the log's own
// masking.
func (e *Endpoint) MaskedHeaders() []*http_context_extractor_config.MaskedHeader {
	return nil
}
