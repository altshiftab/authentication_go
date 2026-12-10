package login_endpoint_config

import (
	"slices"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	t.Parallel()

	config := New()
	if config == nil {
		t.Fatalf("nil config")
	}

	if config.CallbackCookieName != DefaultCallbackCookieName {
		t.Errorf("callback cookie name: got %q", config.CallbackCookieName)
	}
	if config.OauthFlowDuration != DefaultOauthFlowDuration {
		t.Errorf("oauth flow duration: got %v", config.OauthFlowDuration)
	}
}

func TestOptions(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		option Option
		check  func(t *testing.T, config *Config)
	}{
		{
			name:   "with callback cookie name",
			option: WithCallbackCookieName("custom"),
			check: func(t *testing.T, config *Config) {
				if config.CallbackCookieName != "custom" {
					t.Errorf("callback cookie name: got %q", config.CallbackCookieName)
				}
			},
		},
		{
			name:   "with oauth flow duration",
			option: WithOauthFlowDuration(time.Minute),
			check: func(t *testing.T, config *Config) {
				if config.OauthFlowDuration != time.Minute {
					t.Errorf("oauth flow duration: got %v", config.OauthFlowDuration)
				}
			},
		},
		{
			name:   "with nonce",
			option: WithNonce(true),
			check: func(t *testing.T, config *Config) {
				if !config.Nonce {
					t.Error("nonce: got false")
				}
			},
		},
		{
			name:   "with allowed redirect hosts",
			option: WithAllowedRedirectHosts("dd.acme.example.com", "login.acme.example.com"),
			check: func(t *testing.T, config *Config) {
				if !slices.Equal(config.AllowedRedirectHosts, []string{"dd.acme.example.com", "login.acme.example.com"}) {
					t.Errorf("allowed redirect hosts: got %q", config.AllowedRedirectHosts)
				}
				if !config.RestrictRedirectHosts {
					t.Error("restrict redirect hosts: got false")
				}
			},
		},
		{
			name:   "with allowed redirect domains",
			option: WithAllowedRedirectDomains("tenants.example.com"),
			check: func(t *testing.T, config *Config) {
				if !slices.Equal(config.AllowedRedirectDomains, []string{"tenants.example.com"}) {
					t.Errorf("allowed redirect domains: got %q", config.AllowedRedirectDomains)
				}
				if !config.RestrictRedirectHosts {
					t.Error("restrict redirect hosts: got false")
				}
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testCase.check(t, New(testCase.option))
		})
	}
}
