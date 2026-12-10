package id_token_endpoint_config

import (
	"slices"
	"testing"
)

func TestNew(t *testing.T) {
	t.Parallel()

	if config := New(); config == nil {
		t.Fatalf("nil config")
	}
}

func TestWithRequireOrganization(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		options []Option
		want    bool
	}{
		{
			// A deployment that says nothing keeps admitting an account without an organization.
			name: "default",
			want: DefaultRequireOrganization,
		},
		{
			name:    "required",
			options: []Option{WithRequireOrganization(true)},
			want:    true,
		},
		{
			name:    "explicitly not required",
			options: []Option{WithRequireOrganization(false)},
			want:    false,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			config := New(testCase.options...)
			if config.RequireOrganization != testCase.want {
				t.Errorf("%s: RequireOrganization = %v, want %v", testCase.name, config.RequireOrganization, testCase.want)
			}
		})
	}
}

func TestOptions(t *testing.T) {
	t.Parallel()

	invoked := false
	New(func(_ *Config) {
		invoked = true
	})

	if !invoked {
		t.Errorf("expected the option to be invoked")
	}
}

func TestWithReturnUrlDomain(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		options []Option
		want    string
	}{
		{name: "default: no return url", want: ""},
		{name: "a domain", options: []Option{WithReturnUrlDomain("example.com")}, want: "example.com"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := New(testCase.options...).ReturnUrlDomain; got != testCase.want {
				t.Errorf("%s: ReturnUrlDomain = %q, want %q", testCase.name, got, testCase.want)
			}
		})
	}
}

func TestWithAllowedReturnUrls(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		options      []Option
		wantHosts    []string
		wantDomains  []string
		wantRestrict bool
	}{
		{name: "default: none"},
		{name: "hosts", options: []Option{WithAllowedReturnUrlHosts("login.example.com")}, wantHosts: []string{"login.example.com"}, wantRestrict: true},
		{name: "domains", options: []Option{WithAllowedReturnUrlDomains("tenants.example.com")}, wantDomains: []string{"tenants.example.com"}, wantRestrict: true},
		// An unset setting split into nothing still asks for hosts, which the endpoint then refuses.
		{name: "none named", options: []Option{WithAllowedReturnUrlHosts(), WithAllowedReturnUrlDomains()}, wantRestrict: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			config := New(testCase.options...)
			if !slices.Equal(config.AllowedReturnUrlHosts, testCase.wantHosts) {
				t.Errorf("%s: AllowedReturnUrlHosts = %q, want %q", testCase.name, config.AllowedReturnUrlHosts, testCase.wantHosts)
			}
			if !slices.Equal(config.AllowedReturnUrlDomains, testCase.wantDomains) {
				t.Errorf("%s: AllowedReturnUrlDomains = %q, want %q", testCase.name, config.AllowedReturnUrlDomains, testCase.wantDomains)
			}
			if config.RestrictReturnUrlHosts != testCase.wantRestrict {
				t.Errorf("%s: RestrictReturnUrlHosts = %t, want %t", testCase.name, config.RestrictReturnUrlHosts, testCase.wantRestrict)
			}
		})
	}
}
