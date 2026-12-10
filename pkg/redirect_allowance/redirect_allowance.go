// Package redirect_allowance decides which hosts a browser may be sent on to once it is signed in,
// for the endpoints that are told where to send it: the sign-in's start, the ID-token sign-in and
// the magic link, and the sign-in page's renewal of an expired session (navigation_refresh_handler).
//
// By default that is any host of the service's registered domain. A service whose domain is shared
// with what it must not send people to names what it may send them to instead: hosts exactly, and
// domains with every name under them, for the hosts under a domain of its own that come and go. A
// login serving one tenant names the tenant's hosts; a central login serving many names its own
// host and the domains its tenants' hosts sit under, and leaves out whatever else the registered
// domain holds, so that nothing added to it later becomes somewhere a sign-in leads.
package redirect_allowance

import (
	"errors"
	"fmt"
	"strings"

	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/url_allower/url_allower_config"
	altshiftNet "github.com/altshiftab/utils_go/pkg/net"
)

// ErrNotHostName is an allowed host or domain that is not a host name alone: one with a port, a
// scheme, a path, a wildcard or a character no host name has, which no redirect's host could ever
// be.
var ErrNotHostName = errors.New("not a host name")

// Options are the url allower's options for a redirect from a service at domain, the registered
// domain it serves under or localhost: localhost allowed where the service is run on it, and in
// place of every host of the domain, the hosts exactly and the domains with every name under them,
// where either names any. restrict says that a service asked to be held to hosts or domains, and
// has none named an error rather than every host of the domain: a list read from a setting that
// is unset would otherwise open the domain up again. A host or domain that is empty or not a host
// name is an error too, so that a setting that could never match is refused at the start rather
// than refusing every sign-in.
func Options(domain string, hosts []string, domains []string, restrict bool) ([]url_allower_config.Option, error) {
	if domain == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("domain"))
	}

	options := []url_allower_config.Option{url_allower_config.WithAllowLocalhost(altshiftNet.IsLocalhost(domain))}
	if len(hosts) == 0 && len(domains) == 0 {
		if restrict {
			return nil, altshiftErrors.NewWithTrace(empty_error.New("allowed redirect hosts"))
		}
		// The allower compares the registered domain it finds in a URL as it is, lower-cased.
		return append(options, url_allower_config.WithAllowedRegisteredDomains([]string{strings.ToLower(domain)})), nil
	}

	names, err := hostNames(hosts, "allowed redirect host")
	if err != nil {
		return nil, err
	}
	trees, err := hostNames(domains, "allowed redirect domain")
	if err != nil {
		return nil, err
	}

	return append(
		options,
		url_allower_config.WithAllowedDomains(names),
		url_allower_config.WithAllowedDomainsAndSubdomains(trees),
	), nil
}

// hostNames are the names lower-cased, as the allower compares a URL's host, or an error for one
// that is empty or not a host name; what names the names in the error.
func hostNames(names []string, what string) ([]string, error) {
	lowered := make([]string, 0, len(names))
	for _, name := range names {
		if name == "" {
			return nil, altshiftErrors.NewWithTrace(empty_error.New(what))
		}
		if !altshiftNet.IsHostName(name) {
			return nil, altshiftErrors.NewWithTrace(fmt.Errorf("%w: %s %q", ErrNotHostName, what, name))
		}
		lowered = append(lowered, strings.ToLower(name))
	}
	return lowered, nil
}
