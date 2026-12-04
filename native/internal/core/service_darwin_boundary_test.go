//go:build darwin

package core

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gorilla/websocket"
	"wmpfworkbench/internal/app"
	"wmpfworkbench/internal/cdp"
	"wmpfworkbench/internal/config"
	"wmpfworkbench/internal/darwin"
	"wmpfworkbench/internal/launch"
	"wmpfworkbench/internal/opensdk"
	"wmpfworkbench/internal/wxapkgfile"
)

func TestDarwinPublishedLaunchToolUsesSavedValidatedWebsiteSettings(t *testing.T) {
	root := t.TempDir()
	configStore := config.New(filepath.Join(root, "config.json"))
	_, err := configStore.Update(context.Background(), map[string]any{
		"mac_opensdk_origin":          "https://console.example.test",
		"mac_opensdk_ticket_endpoint": "/api/ticket",
		"mac_opensdk_launch_page":     "/tools/launch",
		"mac_opensdk_website_app_id":  "wxd930ea5d5a258f4f",
		"mac_opensdk_original_id":     "gh_0123456789abcdef",
		"mac_opensdk_path":            "pages/home/index",
	})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fixturePublishedLauncher{}
	svc := &Service{Runtime: fake, Config: configStore}
	if !svc.ToolAvailable("launch_published_mac") {
		t.Fatal("published handoff tool should be available on macOS")
	}
	result, err := svc.Call(context.Background(), "launch_published_mac", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if fake.config.OriginalID != "gh_0123456789abcdef" || fake.config.WebsiteAppID != "wxd930ea5d5a258f4f" || fake.config.Path != "pages/home/index" {
		t.Fatalf("saved launch configuration not passed to runtime: %+v", fake.config)
	}
	if result.(opensdk.Result).Stage != "browser_open_requested" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

type fixturePublishedLauncher struct{ config opensdk.Config }

func (f *fixturePublishedLauncher) LaunchPublished(_ context.Context, value opensdk.Config) (opensdk.Result, error) {
	f.config = value
	return opensdk.Result{Stage: "browser_open_requested", SDKResult: "not_observed", Target: value.OriginalID}, nil
}
func (*fixturePublishedLauncher) Launch(context.Context, string, string, int, *bool) (any, error) {
	return nil, nil
}
func (*fixturePublishedLauncher) CloseSession(context.Context, string) (any, error) { return nil, nil }
func (*fixturePublishedLauncher) Sessions() []map[string]any                        { return nil }
func (*fixturePublishedLauncher) Close()                                            {}

func TestDarwinCDPUsesExplicitLoopbackFixtureAndDisconnectsOnlySocket(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var message struct {
				ID     int64          `json:"id"`
				Method string         `json:"method"`
				Params map[string]any `json:"params"`
			}
			if err := conn.ReadJSON(&message); err != nil {
				return
			}
			value := any("FixtureUserAgent")
			typ := "string"
			if message.Params["expression"] == "6*7" {
				value = float64(42)
				typ = "number"
			}
			_ = conn.WriteJSON(map[string]any{"id": message.ID, "result": map[string]any{
				"result": map[string]any{"type": typ, "value": value},
			}})
		}
	}))
	defer server.Close()

	wsEndpoint := "ws" + server.URL[len("http"):] + "/devtools/page/fixture"
	svc := &Service{Runtime: darwin.NewRuntime()}
	result, err := svc.Call(context.Background(), "cdp_connect", map[string]any{"base": wsEndpoint})
	if err != nil {
		t.Fatal(err)
	}
	if result.(map[string]any)["ok"] != true || svc.ConnectionStatus()["connected"] != true {
		t.Fatalf("fixture connection failed: %#v", result)
	}
	evaluated, err := svc.Call(context.Background(), "cdp_evaluate", map[string]any{"expression": "6*7"})
	if err != nil {
		t.Fatal(err)
	}
	var response map[string]any
	if err := json.Unmarshal(evaluated.(json.RawMessage), &response); err != nil {
		t.Fatalf("evaluation response: %v (%T)", err, evaluated)
	}
	inner, _ := response["result"].(map[string]any)
	if inner["value"] != float64(42) {
		t.Fatalf("unexpected fixture eval: %#v", response)
	}
	closed := svc.DisconnectCDP()
	if closed["target_process_stopped"] != false || svc.ConnectionStatus()["connected"] != false {
		t.Fatalf("disconnect should close only our socket: %#v", closed)
	}
	svc.Close()
}

func TestDarwinCDPHTTPDiscoveryAndCapabilityFixture(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/json/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"Browser": "Fixture CDP/1.0"})
		case "/json/list":
			wsURL := "ws" + server.URL[len("http"):] + "/devtools/page/fixture"
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": "fixture", "type": "page", "title": "Authorized fixture", "url": "https://console.example.test/app",
				"webSocketDebuggerUrl": wsURL,
			}})
		case "/devtools/page/fixture":
			conn, err := upgrader.Upgrade(w, req, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			for {
				var message struct {
					ID     int64          `json:"id"`
					Method string         `json:"method"`
					Params map[string]any `json:"params"`
				}
				if err := conn.ReadJSON(&message); err != nil {
					return
				}
				result := map[string]any{}
				if message.Method == "Runtime.evaluate" {
					value := any("FixtureUserAgent")
					typ := "string"
					if message.Params["expression"] == "6*7" {
						value, typ = float64(42), "number"
					}
					result["result"] = map[string]any{"type": typ, "value": value}
				}
				if message.Method == "Debugger.getScriptSource" {
					result["scriptSource"] = "console.log('fixture')"
				}
				if err := conn.WriteJSON(map[string]any{"id": message.ID, "result": result}); err != nil {
					return
				}
				var event map[string]any
				switch message.Method {
				case "Runtime.enable":
					event = map[string]any{"method": "Runtime.consoleAPICalled", "params": map[string]any{"type": "log"}}
				case "Debugger.enable":
					event = map[string]any{"method": "Debugger.scriptParsed", "params": map[string]any{"scriptId": "1", "url": "https://console.example.test/app.js"}}
				case "Network.enable":
					event = map[string]any{"method": "Network.requestWillBeSent", "params": map[string]any{"requestId": "1", "request": map[string]any{"url": "https://console.example.test/api"}}}
				}
				if event != nil {
					if err := conn.WriteJSON(event); err != nil {
						return
					}
				}
			}
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()

	svc := &Service{Runtime: darwin.NewRuntime()}
	discovered, err := svc.Call(context.Background(), "cdp_local_targets", map[string]any{"base": server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if discovered.(map[string]any)["version"].(map[string]any)["Browser"] != "Fixture CDP/1.0" {
		t.Fatalf("unexpected discovery result: %#v", discovered)
	}
	connected, err := svc.Call(context.Background(), "cdp_connect", map[string]any{"base": server.URL, "target_substr": "Authorized fixture"})
	if err != nil || connected.(map[string]any)["ok"] != true {
		t.Fatalf("CDP handshake failed: result=%#v err=%v", connected, err)
	}
	for _, method := range []string{"Runtime.enable", "Debugger.enable", "Network.enable"} {
		if _, err := svc.Call(context.Background(), "cdp_send", map[string]any{"method": method, "params_json": "{}"}); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
	}
	evaluated, err := svc.Call(context.Background(), "cdp_evaluate", map[string]any{"expression": "6*7"})
	if err != nil {
		t.Fatal(err)
	}
	var eval map[string]any
	if err := json.Unmarshal(evaluated.(json.RawMessage), &eval); err != nil || eval["result"].(map[string]any)["value"] != float64(42) {
		t.Fatalf("Runtime.evaluate fixture failed: %#v err=%v", eval, err)
	}
	pageValue, err := svc.Call(context.Background(), "cdp_events", map[string]any{"limit": 10})
	if err != nil {
		t.Fatal(err)
	}
	page := pageValue.(cdp.Page)
	seen := map[string]bool{}
	for _, event := range page.Events {
		seen[event["method"].(string)] = true
	}
	for _, method := range []string{"Runtime.consoleAPICalled", "Debugger.scriptParsed", "Network.requestWillBeSent"} {
		if !seen[method] {
			t.Errorf("missing captured %s event: %#v", method, page.Events)
		}
	}
	scriptsValue, err := svc.Call(context.Background(), "cdp_scripts", map[string]any{})
	if err != nil || scriptsValue.(map[string]any)["count"] != 1 {
		t.Fatalf("script inventory failed: result=%#v err=%v", scriptsValue, err)
	}
	sourceValue, err := svc.Call(context.Background(), "cdp_scripts", map[string]any{"script_id": "1", "offset": 0, "max_bytes": 40000})
	if err != nil || sourceValue.(map[string]any)["scriptSource"] != "console.log('fixture')" {
		t.Fatalf("script source retrieval failed: result=%#v err=%v", sourceValue, err)
	}
	closed := svc.DisconnectCDP()
	if closed["target_process_stopped"] != false {
		t.Fatalf("disconnect must close only the owned fixture socket: %#v", closed)
	}
	svc.Close()
}

func TestDarwinServiceDoesNotInitializeWindowsSidecarOrProfileData(t *testing.T) {
	root := t.TempDir()
	p, err := app.Resolve(root)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(p)
	defer svc.Close()
	for _, path := range []string{
		filepath.Join(p.Data, "desktop", "remote"),
		filepath.Join(p.Data, "desktop", "workspace"),
		filepath.Join(p.Data, "desktop", "network.db"),
		filepath.Join(p.Data, "desktop", "decrypt"),
	} {
		if _, err := os.Stat(path); err == nil {
			t.Errorf("unexpected Windows/user-data side effect: %s", path)
		}
	}
}

func tinyWxapkgFixture(name string, body []byte) []byte {
	indexBytes := uint32(4 + 4 + len(name) + 8)
	bodyBytes := uint32(len(body))
	bodyOffset := uint32(14) + indexBytes
	out := make([]byte, int(bodyOffset)+len(body))
	out[0] = 0xbe
	binary.BigEndian.PutUint32(out[1:5], 1)
	binary.BigEndian.PutUint32(out[5:9], indexBytes)
	binary.BigEndian.PutUint32(out[9:13], bodyBytes)
	out[13] = 0xed
	binary.BigEndian.PutUint32(out[14:18], 1)
	binary.BigEndian.PutUint32(out[18:22], uint32(len(name)))
	copy(out[22:], name)
	at := 22 + len(name)
	binary.BigEndian.PutUint32(out[at:at+4], bodyOffset)
	binary.BigEndian.PutUint32(out[at+4:at+8], bodyBytes)
	copy(out[bodyOffset:], body)
	return out
}

func TestDarwinMCPFilePackageInspectAndExtractDispatch(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "user-copy.wxapkg")
	payload := []byte("fixture app-service bytes")
	if err := os.WriteFile(input, tinyWxapkgFixture("app-service.js", payload), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Service{Runtime: darwin.NewRuntime()}
	inspected, err := s.Call(context.Background(), "decrypt_wxapkg", map[string]any{"action": "inspect", "input_path": input})
	if err != nil {
		t.Fatal(err)
	}
	inspection := inspected.(wxapkgfile.Inspection)
	if len(inspection.Packages) != 1 || inspection.Packages[0].EntryCount != 1 {
		t.Fatalf("inspection=%+v", inspection)
	}
	out := filepath.Join(root, "new-extract")
	extracted, err := s.Call(context.Background(), "decrypt_wxapkg", map[string]any{"action": "extract", "input_path": input, "out_dir": out})
	if err != nil {
		t.Fatal(err)
	}
	result := extracted.(wxapkgfile.Extraction)
	if result.Files != 1 || result.Packages[0].Encrypted || result.Restore == "" {
		t.Fatalf("extraction result=%+v", result)
	}
	got, err := os.ReadFile(filepath.Join(out, "app-service.js"))
	if err != nil || string(got) != string(payload) {
		t.Fatalf("extracted content=%q err=%v", got, err)
	}
}

func TestDarwinBoundaryRejectsWindowsLaunchAndRemoteCDP(t *testing.T) {
	s := &Service{Runtime: darwin.NewRuntime()}
	listingCalled := false
	s.Listing = func(context.Context, string) (launch.Listing, error) {
		listingCalled = true
		return launch.Listing{State: "listed", Listed: true}, nil
	}
	if _, err := s.Call(context.Background(), "launch", map[string]any{"appid": "wx0123456789abcdef"}); err == nil {
		t.Fatal("Mac launch should not fall through to the Windows preparation path")
	}
	if listingCalled {
		t.Fatal("Mac launch unexpectedly performed Windows/app-store preflight")
	}
	for _, endpoint := range []string{"http://127.0.0.1:62000", "ws://[::1]:9222/devtools/page/id"} {
		if err := s.validateCDPEndpoint(endpoint); err != nil {
			t.Errorf("loopback endpoint rejected: %q: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{"http://example.com:9222", "ws://8.8.8.8:9222/devtools/page/id"} {
		if err := s.validateCDPEndpoint(endpoint); err == nil {
			t.Errorf("remote endpoint accepted: %q", endpoint)
		}
	}
	if _, err := s.Call(context.Background(), "cdp_local_targets", map[string]any{"base": "http://example.com:9222"}); err == nil {
		t.Fatal("remote DevTools discovery should be denied before network access")
	}
	status, err := s.Resource("wmpf://status")
	if err != nil || status.(map[string]any)["platform"] != "darwin" {
		t.Fatalf("Mac status resource must not report Windows runtime paths: %#v %v", status, err)
	}
	searchInfo, err := s.Resource("wmpf://reference/search")
	if err != nil || searchInfo.(map[string]any)["online"] != false {
		t.Fatalf("Mac search resource must accurately describe offline-only behavior: %#v %v", searchInfo, err)
	}
	if s.ToolAvailable("launch") || s.ToolAvailable("export_mini_program") || !s.ToolAvailable("cdp_connect") || !s.ToolAvailable("decrypt_wxapkg") {
		t.Fatal("unexpected macOS tool capability matrix")
	}
}
