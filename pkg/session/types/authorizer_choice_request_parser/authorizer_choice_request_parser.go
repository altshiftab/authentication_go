// Package authorizer_choice_request_parser admits a request any of several authorizers admits,
// trying them in order.
//
// A service of one tenant takes two kinds of session: its tenant's own, minted by the tenant's
// login under a cookie of its own, and Intil staff's, minted by the central login. Each is an
// authorizer_request_parser.Parser of its own -- its key, its issuer, its cookie, its roles and its
// tenant -- and this tries them in the order given. The first to admit the request decides it, and
// the handler tells the two apart by the token's issuer.
//
// A request none admits is answered with the first source's refusal: the one a browser should act
// on, which for a tenant service is "sign in at the tenant's login". A later source's refusal says
// something only of the credential it reads, and a 403 from it -- a staff cookie without the role
// -- would otherwise stand in the way of the redirect the first source's 401 brings about. The
// other sources' 401 challenges are added to it, so that a client of either kind of credential is
// told how to present one. A source that fails rather than refuses is answered with its failure,
// since the request was not judged.
//
// Unlike utils_go's choice_request_parser, it runs the sources one after another rather than
// together, so the order decides alone, and a request two sources would both admit is not refused.
//
// The sources must read different credentials. A source that verifies a DPoP proof records it as
// used, so two reading the same Authorization header would have the second refuse the proof the
// first accepted. A cookie source refuses a key-bound token before verifying any proof, so sources
// reading cookies of different names never meet.
package authorizer_choice_request_parser

import (
	"net/http"
	"slices"
	"strings"

	"github.com/altshiftab/authentication_go/pkg/session/types/session_token"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/http/types/www_authenticate"
	"github.com/altshiftab/utils_go/pkg/utils"
)

var _ request_parser.RequestParser[*session_token.Token] = (*Parser)(nil)

type Parser struct {
	Sources []request_parser.RequestParser[*session_token.Token]
}

// Parse is the token of the first source to admit the request. Where none does, it is the first
// failure of a source if one failed, and otherwise the first source's refusal with the other
// sources' 401 challenges added.
func (p *Parser) Parse(request *http.Request) (*session_token.Token, *response_error.ResponseError) {
	if len(p.Sources) == 0 {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(empty_error.New("sources"))}
	}

	var failure *response_error.ResponseError
	refusals := make([]*response_error.ResponseError, 0, len(p.Sources))

	for _, source := range p.Sources {
		if utils.IsNil(source) {
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("source"))}
		}

		token, responseError := source.Parse(request)
		if responseError == nil {
			if token == nil {
				return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token"))}
			}
			return token, nil
		}

		if responseError.ServerError != nil {
			if failure == nil {
				failure = responseError
			}
			continue
		}

		refusals = append(refusals, responseError)
	}

	if failure != nil {
		return nil, failure
	}

	return nil, withChallenges(refusals[0], refusals[1:])
}

func unauthorized(responseError *response_error.ResponseError) bool {
	return responseError != nil && responseError.ProblemDetail != nil && responseError.ProblemDetail.Status == http.StatusUnauthorized
}

// withChallenges is chosen with the WWW-Authenticate challenges of the other 401 refusals added, as
// a copy so that no source's refusal is changed under it; chosen itself where there are none to add
// or it is not a 401.
func withChallenges(chosen *response_error.ResponseError, others []*response_error.ResponseError) *response_error.ResponseError {
	if !unauthorized(chosen) {
		return chosen
	}

	present := map[string]struct{}{}
	for _, header := range chosen.Headers {
		if header != nil && strings.EqualFold(header.Name, www_authenticate.HeaderName) {
			present[header.Value] = struct{}{}
		}
	}

	var added []*muxResponse.HeaderEntry
	for _, other := range others {
		if !unauthorized(other) {
			continue
		}
		for _, header := range other.Headers {
			if header == nil || !strings.EqualFold(header.Name, www_authenticate.HeaderName) {
				continue
			}
			if _, ok := present[header.Value]; ok {
				continue
			}
			present[header.Value] = struct{}{}
			added = append(added, header)
		}
	}
	if len(added) == 0 {
		return chosen
	}

	merged := *chosen
	merged.Headers = append(slices.Clone(chosen.Headers), added...)
	return &merged
}

// New tries the sources in the order given. It refuses none, and a nil one.
func New(sources ...request_parser.RequestParser[*session_token.Token]) (*Parser, error) {
	if len(sources) == 0 {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("sources"))
	}

	for _, source := range sources {
		if utils.IsNil(source) {
			return nil, altshiftErrors.NewWithTrace(nil_error.New("source"))
		}
	}

	return &Parser{Sources: slices.Clone(sources)}, nil
}
