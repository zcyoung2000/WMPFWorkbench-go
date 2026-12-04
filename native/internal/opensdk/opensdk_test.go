package opensdk

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func fixtureConfig() Config {
	return Config{
		Origin: "https://mini.example.com", TicketEndpoint: "/api/pc-opensdk/ticket",
		LaunchPage: "/tools/wmpf-launch", WebsiteAppID: "wx0123456789abcdef",
		OriginalID: "gh_0123456789abcdef", Path: "pages/index/index?from=fixture",
	}
}

func TestValidateConfigRequiresRealSameOriginHTTPSInputs(t *testing.T) {
	if err := ValidateConfig(fixtureConfig()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"wails origin":                    func(c *Config) { c.Origin = "wails://wmpfworkbench" },
		"origin path":                     func(c *Config) { c.Origin = "https://mini.example.com/" },
		"origin empty query marker":       func(c *Config) { c.Origin = "https://mini.example.com?" },
		"invalid DNS label":               func(c *Config) { c.Origin = "https://bad_.example.com" },
		"loopback":                        func(c *Config) { c.Origin = "https://127.0.0.1" },
		"ticket query string":             func(c *Config) { c.TicketEndpoint = "/api/ticket?access_token=secret" },
		"page query string":               func(c *Config) { c.LaunchPage = "/launch?token=secret" },
		"cross-origin ticket":             func(c *Config) { c.TicketEndpoint = "https://attacker.example/ticket" },
		"protocol-relative ticket":        func(c *Config) { c.TicketEndpoint = "//attacker.example/ticket" },
		"path traversal":                  func(c *Config) { c.LaunchPage = "/a/../launch" },
		"website id confused with target": func(c *Config) { c.OriginalID = c.WebsiteAppID },
		"uppercase website app id":        func(c *Config) { c.WebsiteAppID = "WX0123456789ABCDEF" },
	} {
		t.Run(name, func(t *testing.T) {
			config := fixtureConfig()
			mutate(&config)
			if err := ValidateConfig(config); err == nil {
				t.Fatal("expected validation failure")
			}
		})
	}
}

func TestBuildHandoffURLKeepsOnlyNonSecretDescriptorInFragment(t *testing.T) {
	config := fixtureConfig()
	raw, err := BuildHandoffURL(config)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "mini.example.com" || u.Path != "/tools/wmpf-launch" || u.RawQuery != "" {
		t.Fatalf("unexpected handoff destination: %s", raw)
	}
	if !strings.HasPrefix(u.Fragment, "wmpf_launch=") {
		t.Fatalf("missing launch descriptor: %s", u.Fragment)
	}
	encoded := strings.TrimPrefix(u.Fragment, "wmpf_launch=")
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var request Request
	if err := json.Unmarshal(payload, &request); err != nil {
		t.Fatal(err)
	}
	if request.Version != 1 || request.AppID != config.WebsiteAppID || request.UserName != config.OriginalID || request.Path != config.Path || request.TicketEndpoint != config.TicketEndpoint {
		t.Fatalf("unexpected request descriptor: %+v", request)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	if _, exists := fields["ticket"]; exists {
		t.Fatal("handoff descriptor must not contain a ticket")
	}
	result, err := Launch(config)
	if err != nil {
		t.Fatal(err)
	}
	if result.Stage != "https_page_handoff_ready" || result.SDKResult != "not_observed" || result.HandoffURL == "" {
		t.Fatalf("unexpected staged result: %+v", result)
	}
	encodedResult, _ := json.Marshal(result)
	if strings.Contains(string(encodedResult), "HandoffURL") || strings.Contains(string(encodedResult), raw) {
		t.Fatal("sensitive browser handoff URL should not be serialized to the UI")
	}
}
