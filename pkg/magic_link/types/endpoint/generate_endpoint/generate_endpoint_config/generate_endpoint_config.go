package generate_endpoint_config

import (
	"context"
	"fmt"
	"github.com/altshiftab/authentication_go/pkg/log_options"
	"net/mail"
	"net/url"
	"time"
	"uuid"

	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/mail/types/message"
)

var (
	DefaultPath                 = "/api/login/magic/generate"
	DefaultLinkExpiration       = 15 * time.Minute
	DefaultMaxBytes       int64 = 512
	DefaultMessageBuilder       = func(toAddress *mail.Address, linkUrl *url.URL, expiresAt time.Time, acceptLanguage *altshiftHttpTypes.AcceptLanguage) (*message.Body, error) {
		content := fmt.Sprintf(
			"Click the link below to sign in. The link expires at %s.\r\n\r\n%s\r\n\r\nIf you did not request this email, you can safely ignore it.\r\n",
			expiresAt.UTC().Format(time.RFC1123),
			linkUrl.String(),
		)
		return &message.Body{Content: []byte(content), ContentType: "text/plain; charset=utf-8"}, nil
	}
	DefaultSubjectBuilder = func(_ *altshiftHttpTypes.AcceptLanguage) string {
		return "Sign in"
	}
	DefaultMakeNonce = func() string { return uuid.New().String() }
)

type MessageBuilder func(toAddress *mail.Address, linkUrl *url.URL, expiresAt time.Time, acceptLanguage *altshiftHttpTypes.AcceptLanguage) (*message.Body, error)

type SubjectBuilder func(acceptLanguage *altshiftHttpTypes.AcceptLanguage) string

// AccountChecker says whether a link may be sent to the address. Where the request names where the
// link sends them, ctx carries it, as session_manager.ReturnUrlFromContext reads it.
type AccountChecker func(ctx context.Context, emailAddress string) (bool, error)

type Config struct {
	Path               string
	LinkExpiration     time.Duration
	SubjectBuilder     SubjectBuilder
	MaxBytes           int64
	MessageBuilder     MessageBuilder
	MakeNonce          func() string
	ReplyToAddresses   []*mail.Address
	AccountChecker     AccountChecker
	MinResponseLatency time.Duration

	// AllowedRedirectHosts and AllowedRedirectDomains, where either is set, are where a link may
	// send whoever follows it in place of every host of the registered domain: the hosts exactly,
	// and the domains with every name under them. Empty by default.
	AllowedRedirectHosts   []string
	AllowedRedirectDomains []string
	// RestrictRedirectHosts is a config WithAllowedRedirectHosts or WithAllowedRedirectDomains was
	// given, whose hosts or domains the endpoint then holds to be named even where none are.
	RestrictRedirectHosts bool

	// Log is what the endpoint's audit lines say about the person they concern, and what the
	// service adds to them; see log_options. Empty by default: an id, and no address at all.
	Log *log_options.Config
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{
		Log:            log_options.New(),
		Path:           DefaultPath,
		LinkExpiration: DefaultLinkExpiration,
		SubjectBuilder: DefaultSubjectBuilder,
		MaxBytes:       DefaultMaxBytes,
		MessageBuilder: DefaultMessageBuilder,
		MakeNonce:      DefaultMakeNonce,
	}
	for _, option := range options {
		option(config)
	}

	return config
}

func WithPath(path string) Option {
	return func(config *Config) {
		config.Path = path
	}
}

func WithLinkExpiration(linkExpiration time.Duration) Option {
	return func(config *Config) {
		config.LinkExpiration = linkExpiration
	}
}

func WithSubjectBuilder(subjectBuilder SubjectBuilder) Option {
	return func(config *Config) {
		config.SubjectBuilder = subjectBuilder
	}
}

func WithMaxBytes(maxBytes int64) Option {
	return func(config *Config) {
		config.MaxBytes = maxBytes
	}
}

func WithMessageBuilder(messageBuilder MessageBuilder) Option {
	return func(config *Config) {
		config.MessageBuilder = messageBuilder
	}
}

func WithMakeNonce(makeNonce func() string) Option {
	return func(config *Config) {
		config.MakeNonce = makeNonce
	}
}

func WithReplyToAddresses(replyToAddresses []*mail.Address) Option {
	return func(config *Config) {
		config.ReplyToAddresses = replyToAddresses
	}
}

func WithAccountChecker(accountChecker AccountChecker) Option {
	return func(config *Config) {
		config.AccountChecker = accountChecker
	}
}

func WithMinResponseLatency(minResponseLatency time.Duration) Option {
	return func(config *Config) {
		config.MinResponseLatency = minResponseLatency
	}
}

// WithLog sets what the endpoint's audit lines say about the person they concern, and what the
// service adds to them, from log_options' options.
func WithLog(options ...log_options.Option) Option {
	return func(config *Config) {
		config.Log = log_options.New(options...)
	}
}

// WithAllowedRedirectHosts holds where a link sends whoever follows it, once signed in, to these
// hosts exactly, beside any domains WithAllowedRedirectDomains names, in place of every host of
// the registered domain the endpoint is initialized with: as
// login_endpoint_config.WithAllowedRedirectHosts holds the sign-in's start, which a link is the
// other way into. The endpoint refuses to start with no hosts or domains named, so that a list
// read from an unset setting does not open the registered domain up again.
func WithAllowedRedirectHosts(hosts ...string) Option {
	return func(config *Config) {
		config.AllowedRedirectHosts = hosts
		config.RestrictRedirectHosts = true
	}
}

// WithAllowedRedirectDomains holds where a link sends whoever follows it to these domains and every
// name under them, beside any hosts WithAllowedRedirectHosts names; see WithAllowedRedirectHosts.
func WithAllowedRedirectDomains(domains ...string) Option {
	return func(config *Config) {
		config.AllowedRedirectDomains = domains
		config.RestrictRedirectHosts = true
	}
}
