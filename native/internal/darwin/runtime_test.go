package darwin

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"wmpfworkbench/internal/opensdk"
)

func TestLaunchPublishedMacUsesValidatedHTTPSHandoffAndReportsOnlyBrowserRequest(t *testing.T) {
	config := opensdk.Config{
		Origin: "https://console.example.test", TicketEndpoint: "/api/ticket",
		LaunchPage: "/tools/launch", WebsiteAppID: "wxd930ea5d5a258f4f",
		OriginalID: "gh_0123456789abcdef", Path: "pages/home/index",
	}
	var opened string
	r := &Runtime{openURL: func(_ context.Context, value string) error { opened = value; return nil }}
	result, err := r.LaunchPublished(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(opened, "https://console.example.test/tools/launch#wmpf_launch=") {
		t.Fatalf("expected same-origin HTTPS handoff, got %q", opened)
	}
	if result.Stage != "browser_open_requested" || result.SDKResult != "not_observed" || result.HandoffURL != "" {
		t.Fatalf("unexpected handoff status: %+v", result)
	}
	if r.ToolAvailable("launch_published_mac") != (runtime.GOOS == "darwin") {
		t.Fatal("MCP handoff tool availability must follow the host platform")
	}
}

func TestDiscoverAtReadsOnlyBundleMetadataAndEngineCandidates(t *testing.T) {
	root := t.TempDir()
	bundle := filepath.Join(root, "WeChat.app")
	appex := filepath.Join(bundle, "Contents", "MacOS", "WeChatAppEx.app")
	writeInfo := func(path string, values map[string]string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		content := "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict>"
		for key, value := range values {
			content += "<key>" + key + "</key><string>" + value + "</string>"
		}
		content += "</dict></plist>"
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeInfo(filepath.Join(bundle, "Contents", "Info.plist"), map[string]string{
		"CFBundleIdentifier": "com.tencent.xinWeChat", "CFBundleShortVersionString": "4.2.1", "CFBundleVersion": "270604",
	})
	writeInfo(filepath.Join(appex, "Contents", "Info.plist"), map[string]string{
		"CFBundleShortVersionString": "2.5.9.26333", "CFBundleVersion": "9.26333",
		"CFBundleIdentifier": "org.example.owned-appex", "CFBundleExecutable": "OwnedAppEx",
	})
	payload := filepath.Join(appex, "Contents", "Resources", "WeChatAppEx Framework.framework", "Versions", "C", "WeChatAppEx Framework")
	writeInfo(filepath.Join(filepath.Dir(payload), "Resources", "Info.plist"), map[string]string{
		"CFBundleIdentifier": "org.example.owned-engine", "CFBundleExecutable": "OwnedEngine",
	})
	if err := os.MkdirAll(filepath.Dir(payload), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payload, []byte("fixture-engine-image"), 0600); err != nil {
		t.Fatal(err)
	}

	env := DiscoverAt([]string{bundle})
	if !env.WeChat.Installed || env.WeChat.BundleID != "com.tencent.xinWeChat" || env.WeChat.Version != "4.2.1" || env.WeChat.Build != "270604" {
		t.Fatalf("unexpected WeChat metadata: %+v", env.WeChat)
	}
	if env.WeChat.AppExVersion != "2.5.9.26333" || env.WeChat.AppExBuild != "9.26333" ||
		env.WeChat.AppExBundleID != "org.example.owned-appex" || env.WeChat.AppExExecutable != "OwnedAppEx" {
		t.Fatalf("unexpected AppEx metadata: %+v", env.WeChat)
	}
	if len(env.WeChat.EngineCandidates) != 2 || !env.WeChat.EngineCandidates[0].Exists || env.WeChat.EngineCandidates[0].Bytes != int64(len("fixture-engine-image")) {
		t.Fatalf("engine candidates: %+v", env.WeChat.EngineCandidates)
	}
	if env.WeChat.EngineCandidates[0].BundleID != "org.example.owned-engine" ||
		env.WeChat.EngineCandidates[0].Executable != "OwnedEngine" {
		t.Fatalf("framework identity must come from its own public plist: %+v", env.WeChat.EngineCandidates[0])
	}
	if env.WeChat.EngineCandidates[1].BundleID != "" || env.WeChat.EngineCandidates[1].Executable != "" {
		t.Fatal("missing framework metadata must not inherit another bundle's identity")
	}
	if env.WeChat.EngineCandidates[0].LoadStatus == "" {
		t.Fatal("must distinguish static presence from loaded runtime state")
	}
}

func TestDiscoverAtMissingBundle(t *testing.T) {
	env := DiscoverAt([]string{filepath.Join(t.TempDir(), "missing.app")})
	if env.WeChat.Installed || len(env.WeChat.EngineCandidates) != 0 {
		t.Fatalf("unexpected bundle: %+v", env.WeChat)
	}
}

func TestValidateLoopbackEndpoint(t *testing.T) {
	for _, endpoint := range []string{"http://127.0.0.1:62000", "ws://[::1]:9222/devtools/page/id"} {
		if err := ValidateLoopbackEndpoint(endpoint); err != nil {
			t.Errorf("expected %q to pass: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{"", "http://example.com:9222", "ws://8.8.8.8:9222/devtools", "http://127.0.0.1:9222@evil.example", "ftp://127.0.0.1:9222"} {
		if err := ValidateLoopbackEndpoint(endpoint); err == nil {
			t.Errorf("expected %q to fail", endpoint)
		}
	}
}
