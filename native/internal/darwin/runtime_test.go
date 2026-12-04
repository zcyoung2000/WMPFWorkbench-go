package darwin

import (
	"os"
	"path/filepath"
	"testing"
)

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
	})
	payload := filepath.Join(appex, "Contents", "Resources", "WeChatAppEx Framework.framework", "Versions", "C", "WeChatAppEx Framework")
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
	if env.WeChat.AppExVersion != "2.5.9.26333" || env.WeChat.AppExBuild != "9.26333" {
		t.Fatalf("unexpected AppEx metadata: %+v", env.WeChat)
	}
	if len(env.WeChat.EngineCandidates) != 2 || !env.WeChat.EngineCandidates[0].Exists || env.WeChat.EngineCandidates[0].Bytes != int64(len("fixture-engine-image")) {
		t.Fatalf("engine candidates: %+v", env.WeChat.EngineCandidates)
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
