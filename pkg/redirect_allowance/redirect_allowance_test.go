package redirect_allowance

import (
	"errors"
	"net/url"
	"testing"

	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/url_allower"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/url_allower/url_allower_config"
	altshiftTestingCmp "github.com/altshiftab/utils_go/pkg/testing/cmp"
)

// What the options allow is what the allower makes of them, so that is what is asked.
func TestOptions(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		domain  string
		hosts   []string
		domains []string
		// restrict is what the endpoints pass for hosts or domains asked for, which names change
		// nothing about.
		restrict bool
		allowed  []string
		refused  []string
	}{
		{
			name:    "none named: every host of the registered domain",
			domain:  "example.com",
			allowed: []string{"https://example.com/", "https://status.example.com/", "https://dd.acme.tenants.example.com/"},
			refused: []string{"https://example.org/", "http://status.example.com/", "javascript://status.example.com/%0aalert(1)"},
		},
		{
			name:    "none named, the domain in another case",
			domain:  "Example.COM",
			allowed: []string{"https://example.com/", "https://status.example.com/"},
			refused: []string{"https://example.org/"},
		},
		{
			name:     "hosts and domains named: those alone",
			domain:   "example.com",
			hosts:    []string{"Login.example.com"},
			domains:  []string{"tenants.example.com", "admin.example.com"},
			restrict: true,
			allowed: []string{
				"https://login.example.com/oauth/authorize?client_id=a",
				"https://tenants.example.com/",
				"https://dd.acme.tenants.example.com/orders",
				"https://office.admin.example.com/",
			},
			refused: []string{
				"https://example.com/",
				"https://status.example.com/",
				"https://x.login.example.com/",
				"https://eviltenants.example.com/",
				"https://example.org/",
				"http://dd.acme.tenants.example.com/",
			},
		},
		{
			name:    "a domain named alone",
			domain:  "example.com",
			domains: []string{"tenants.example.com"},
			allowed: []string{"https://dd.acme.tenants.example.com/"},
			refused: []string{"https://login.example.com/"},
		},
		{
			name:    "run on this machine",
			domain:  "localhost",
			hosts:   []string{"login.example.com"},
			allowed: []string{"http://localhost:8080/", "https://login.example.com/"},
			refused: []string{"https://status.example.com/"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			options, err := Options(testCase.domain, testCase.hosts, testCase.domains, testCase.restrict)
			if err != nil {
				t.Fatalf("%s: options: %v", testCase.name, err)
			}
			config := url_allower_config.New(options...)

			for _, address := range testCase.allowed {
				parsed, err := url.Parse(address)
				if err != nil {
					t.Fatalf("%s: url parse: %v", testCase.name, err)
				}
				if refusal := url_allower.Validate(parsed, config); refusal != nil {
					t.Errorf("%s: %s refused: %#v", testCase.name, address, refusal)
				}
			}
			for _, address := range testCase.refused {
				parsed, err := url.Parse(address)
				if err != nil {
					t.Fatalf("%s: url parse: %v", testCase.name, err)
				}
				if refusal := url_allower.Validate(parsed, config); refusal == nil {
					t.Errorf("%s: %s allowed", testCase.name, address)
				}
			}
		})
	}
}

// A setting no redirect's host could match is refused, rather than refusing every sign-in.
func TestOptions_Refused(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		domain    string
		hosts     []string
		domains   []string
		restrict  bool
		wantEmpty string
		wantErr   error
	}{
		{name: "no domain", wantEmpty: "domain"},
		{name: "an empty host", domain: "example.com", hosts: []string{""}, wantEmpty: "allowed redirect host"},
		{name: "an empty domain", domain: "example.com", domains: []string{"tenants.example.com", ""}, wantEmpty: "allowed redirect domain"},
		{name: "a host with a port", domain: "example.com", hosts: []string{"login.example.com:443"}, wantErr: ErrNotHostName},
		{name: "a host written as a URL", domain: "example.com", hosts: []string{"https://login.example.com"}, wantErr: ErrNotHostName},
		{name: "a domain with a path", domain: "example.com", domains: []string{"tenants.example.com/x"}, wantErr: ErrNotHostName},
		{name: "a domain with a space", domain: "example.com", domains: []string{"tenants example.com"}, wantErr: ErrNotHostName},
		{name: "asked for, none named", domain: "example.com", restrict: true, wantEmpty: "allowed redirect hosts"},
		{name: "asked for, empty lists", domain: "example.com", hosts: []string{}, domains: []string{}, restrict: true, wantEmpty: "allowed redirect hosts"},
		{name: "a wildcard", domain: "example.com", domains: []string{"*.tenants.example.com"}, wantErr: ErrNotHostName},
		{name: "a leading dot", domain: "example.com", domains: []string{".tenants.example.com"}, wantErr: ErrNotHostName},
		{name: "a root dot", domain: "example.com", hosts: []string{"login.example.com."}, wantErr: ErrNotHostName},
		{name: "a newline", domain: "example.com", hosts: []string{"login.example.com\n"}, wantErr: ErrNotHostName},
		{name: "two names in one", domain: "example.com", domains: []string{"a.example.com,b.example.com"}, wantErr: ErrNotHostName},
		{name: "not in ascii", domain: "example.com", hosts: []string{"login.exämple.com"}, wantErr: ErrNotHostName},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			_, err := Options(testCase.domain, testCase.hosts, testCase.domains, testCase.restrict)
			if testCase.wantErr != nil {
				if !errors.Is(err, testCase.wantErr) {
					t.Errorf("%s: %v, want %v", testCase.name, err, testCase.wantErr)
				}
				return
			}
			altshiftTestingCmp.CompareErr(t, err, empty_error.New(testCase.wantEmpty))
		})
	}
}
