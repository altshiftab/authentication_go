package page

import (
	"strings"
	"testing"
)

func TestRenderConsent(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		redirectUri    string
		wantFormAction string
		wantWarning    bool
	}{
		{name: "a web client", redirectUri: "https://claude.ai/api/mcp/auth_callback", wantFormAction: "form-action 'self' https://claude.ai;"},
		{name: "an app on the user's machine", redirectUri: "http://localhost:53682/callback", wantFormAction: "form-action 'self' http://localhost:*;", wantWarning: true},
		// A scheme alone is a CSP scheme-source.
		{name: "an app on the user's phone", redirectUri: "se.vvvp.vocab:/oauth2redirect", wantFormAction: "form-action 'self' se.vvvp.vocab:;", wantWarning: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			body, headers, err := RenderConsent(&Consent{
				ClientName:   `Claude <script>alert(1)</script>`,
				ClientId:     "https://claude.ai/oauth/mcp",
				RedirectUri:  testCase.redirectUri,
				ResourceName: "Vocab",
				ResourceUrl:  "https://vocab.vvvp.se/mcp",
				Scope:        "vocab",
				RequestId:    "a-request",
				DecisionPath: "/oauth/authorize/decision",
			})
			if err != nil {
				t.Fatalf("%s: %v", testCase.name, err)
			}

			page := string(body)
			// The client names itself, so its name is text, never markup.
			if strings.Contains(page, "<script>") || !strings.Contains(page, "&lt;script&gt;") {
				t.Errorf("%s: the client's name is not escaped: %s", testCase.name, page)
			}
			if !strings.Contains(page, `name="request_id" value="a-request"`) || !strings.Contains(page, `action="/oauth/authorize/decision"`) {
				t.Errorf("%s: no form answering the request: %s", testCase.name, page)
			}
			if hasWarning := strings.Contains(page, "on this computer") || strings.Contains(page, "on this device"); hasWarning != testCase.wantWarning {
				t.Errorf("%s: warning %t, want %t", testCase.name, hasWarning, testCase.wantWarning)
			}

			values := map[string]string{}
			for _, h := range headers {
				values[h.Name] = h.Value
			}
			policy := values["Content-Security-Policy"]
			for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", testCase.wantFormAction} {
				if !strings.Contains(policy+";", want) {
					t.Errorf("%s: policy %q lacks %q", testCase.name, policy, want)
				}
			}
			if values["Cache-Control"] != "no-store" || values["X-Frame-Options"] != "DENY" {
				t.Errorf("%s: headers %v", testCase.name, values)
			}
		})
	}
}

func TestRenderConsent_Identity(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		identity   *IdentityConsent
		scope      string
		wantShown  []string
		wantAbsent []string
	}{
		{
			name:       "with the address",
			identity:   &IdentityConsent{EmailAddress: "member@example.com", SharesEmailAddress: true},
			scope:      "openid email",
			wantShown:  []string{"Sign in to Acme login as member@example.com?", "your account and its email address", "who you are, openid email"},
			wantAbsent: []string{"to use", "Access"},
		},
		{
			name:       "without the address",
			identity:   &IdentityConsent{EmailAddress: "member@example.com"},
			scope:      "openid",
			wantShown:  []string{"Sign in to Acme login as member@example.com?", "who you are: your account, and when"},
			wantAbsent: []string{"its email address", "Access"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			body, _, err := RenderConsent(&Consent{
				ClientName:   "Acme login",
				ClientId:     "https://login.acme.example.com",
				RedirectUri:  "https://login.acme.example.com/api/oidc/callback",
				Scope:        testCase.scope,
				RequestId:    "a-request",
				DecisionPath: "/oauth/authorize/decision",
				Identity:     testCase.identity,
			})
			if err != nil {
				t.Fatalf("%s: %v", testCase.name, err)
			}

			page := string(body)
			for _, want := range testCase.wantShown {
				if !strings.Contains(page, want) {
					t.Errorf("%s: the page lacks %q: %s", testCase.name, want, page)
				}
			}
			for _, absent := range testCase.wantAbsent {
				if strings.Contains(page, absent) {
					t.Errorf("%s: the page has %q: %s", testCase.name, absent, page)
				}
			}
		})
	}
}

func TestRenderMessage(t *testing.T) {
	t.Parallel()

	body, headers, err := RenderMessage("Refused", `<b>bold</b>`)
	if err != nil {
		t.Fatalf("render message: %v", err)
	}
	if strings.Contains(string(body), "<b>") {
		t.Errorf("the detail is not escaped: %s", body)
	}
	for _, h := range headers {
		if h.Name == "Content-Security-Policy" && !strings.Contains(h.Value, "form-action 'none'") {
			t.Errorf("policy %q", h.Value)
		}
	}
}
