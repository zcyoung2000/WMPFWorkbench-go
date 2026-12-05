// Package darwin provides the supported macOS boundary: read-only discovery of
// the public WeChat app bundle, a normal user-directed open action, and explicit
// loopback DevTools connections. It never injects into or attaches to a running
// WeChat process.
package darwin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"wmpfworkbench/internal/opensdk"
)

type Runtime struct {
	openURL func(context.Context, string) error
}

func NewRuntime() *Runtime { return &Runtime{} }

func (r *Runtime) LaunchPublished(ctx context.Context, value opensdk.Config) (opensdk.Result, error) {
	if err := opensdk.ValidateConfig(value); err != nil {
		return opensdk.Result{}, err
	}
	result, err := opensdk.Launch(value)
	if err != nil {
		return opensdk.Result{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if r.openURL != nil {
		err = r.openURL(ctx, result.HandoffURL)
	} else {
		err = exec.CommandContext(ctx, "/usr/bin/open", result.HandoffURL).Run()
	}
	if err != nil {
		return opensdk.Result{}, fmt.Errorf("打开配置的 HTTPS 业务页面失败: %w", err)
	}
	result.Stage = "browser_open_requested"
	result.Message = "已请求默认浏览器打开配置的获权 HTTPS 页面。目标参数仅在 fragment；页面 helper 清除 fragment 后才向同源服务端申请一次性 ticket 并调用官方 SDK。工作台不会观察 SDK 返回、目标身份或首屏。"
	result.HandoffURL = ""
	return result, nil
}

func (r *Runtime) Launch(context.Context, string, string, int, *bool) (any, error) {
	return nil, errors.New("macOS 不支持通过 Windows 独立宿主接口启动小程序；已获权的网站可配置 OpenSDK 页面交接后使用 launch_published_mac，目标首屏仍需在客户端单独验收")
}

func (r *Runtime) NativeLaunch(ctx context.Context, _ string, _ string, _ int, _ *bool) (any, error) {
	return r.Launch(ctx, "", "", 0, nil)
}

func (r *Runtime) CloseSession(context.Context, string) (any, error) {
	return nil, errors.New("macOS 工作台没有自行创建的小程序进程；请在微信中关闭小程序，工作台只管理自己的调试连接")
}

func (r *Runtime) Sessions() []map[string]any { return []map[string]any{} }
func (r *Runtime) Close()                     {}
func (r *Runtime) LocalOnlyCDP() bool         { return true }
func (r *Runtime) OfflineSearchOnly() bool    { return true }

func (r *Runtime) ToolAvailable(name string) bool {
	switch name {
	case "runtime_status", "search_mini_programs", "cdp_connect", "cdp_local_targets",
		"cdp_evaluate", "cdp_send", "cdp_events", "cdp_scripts", "decrypt_wxapkg":
		return true
	case "launch_published_mac":
		return runtime.GOOS == "darwin"
	default:
		return false
	}
}

func (r *Runtime) ResourceAvailable(uri string) bool {
	return uri == "wmpf://status" || uri == "wmpf://reference/search"
}

func (r *Runtime) RuntimeStatus() map[string]any {
	return map[string]any{"platform": runtime.GOOS, "architecture": runtime.GOARCH,
		"runtime_available": false, "independent_host": false, "sessions": []any{},
		"environment": Discover(),
		"note":        "本机微信调试仅在用户提供并授权的 loopback DevTools 端点可用时连接；未发现端点不代表微信未运行"}
}

func (r *Runtime) Capabilities() []Capability {
	return []Capability{
		{ID: "environment", Status: "available", Detail: "只读检查公开 WeChat.app / AppEx bundle 元数据"},
		{ID: "open_wechat", Status: "available", Detail: "由用户点击后调用 macOS open 激活正常微信客户端"},
		{ID: "cdp_attach", Status: "conditional", Detail: "仅支持用户显式提供的本机 loopback DevTools / LanDebug 端点；功能取决于目标授权与实际协议"},
		{ID: "launch_published", Status: "conditional", Detail: "可配置获权网站应用 HTTPS origin、同源 ticket 路由、网站 AppID、目标原始 ID 与启动页；真实 SDK 调用仍须网站端集成、账号授权和客户端权限"},
		{ID: "independent_host", Status: "probe_only", Detail: "固定版本载荷的隔离探针已验证版本、QI 拒绝分支与线程活性；第三次受限 Core 观测在精确返回点取得 bootstrap_check_in 错误码 1100（BOOTSTRAP_NOT_PRIVILEGED），公开包装器返回 0 后仍 SIGTRAP，已回收且禁止第四次调用。环境发现仅读公开元数据，不执行引擎；宿主 ready、登录、授权与目标首屏未验收"},
		{ID: "offline_package", Status: "available_with_limits", Detail: "仅处理用户显式选择的 wxapkg 文件或目录；V1MMWX 可用用户提供的 AppID 解密，明文包可直接解包。源码反编译/工程结构恢复不在此能力内"},
	}
}

type Capability struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type EngineFile struct {
	Role       string   `json:"role"`
	Path       string   `json:"path,omitempty"`
	BundleID   string   `json:"bundle_id,omitempty"`
	Executable string   `json:"executable,omitempty"`
	Exists     bool     `json:"exists"`
	Bytes      int64    `json:"bytes,omitempty"`
	Archs      []string `json:"architectures,omitempty"`
	LoadStatus string   `json:"load_status"`
}

type WeChatBundle struct {
	Installed        bool         `json:"installed"`
	Path             string       `json:"path,omitempty"`
	BundleID         string       `json:"bundle_id,omitempty"`
	Version          string       `json:"version,omitempty"`
	Build            string       `json:"build,omitempty"`
	AppExPath        string       `json:"appex_path,omitempty"`
	AppExBundleID    string       `json:"appex_bundle_id,omitempty"`
	AppExExecutable  string       `json:"appex_executable,omitempty"`
	AppExVersion     string       `json:"appex_version,omitempty"`
	AppExBuild       string       `json:"appex_build,omitempty"`
	EngineCandidates []EngineFile `json:"engine_candidates"`
}

type Environment struct {
	Platform     string       `json:"platform"`
	Architecture string       `json:"architecture"`
	WeChat       WeChatBundle `json:"wechat"`
	Capabilities []Capability `json:"capabilities"`
	Privacy      string       `json:"privacy"`
}

func Discover() Environment {
	return DiscoverAt(wechatCandidates())
}

func DiscoverAt(candidates []string) Environment {
	env := Environment{Platform: runtime.GOOS, Architecture: runtime.GOARCH,
		WeChat: WeChatBundle{EngineCandidates: []EngineFile{}}, Capabilities: (&Runtime{}).Capabilities(),
		Privacy: "仅读取公开应用包 Info.plist 与二进制文件元数据；不会扫描聊天、登录数据库、账号缓存或微信进程"}
	for _, candidate := range candidates {
		bundlePath, err := filepath.Abs(candidate)
		if err != nil {
			continue
		}
		plist := filepath.Join(bundlePath, "Contents", "Info.plist")
		if st, err := os.Stat(plist); err != nil || !st.Mode().IsRegular() {
			continue
		}
		env.WeChat = inspectWeChatBundle(bundlePath)
		break
	}
	return env
}

func wechatCandidates() []string {
	out := []string{}
	if explicit := strings.TrimSpace(os.Getenv("WMPF_WECHAT_APP")); explicit != "" {
		out = append(out, explicit)
	}
	out = append(out, "/Applications/WeChat.app")
	if home, err := os.UserHomeDir(); err == nil {
		out = append(out, filepath.Join(home, "Applications", "WeChat.app"))
	}
	return out
}

func inspectWeChatBundle(path string) WeChatBundle {
	info := filepath.Join(path, "Contents", "Info.plist")
	bundle := WeChatBundle{Installed: true, Path: path, EngineCandidates: []EngineFile{}}
	bundle.BundleID = plistString(info, "CFBundleIdentifier")
	bundle.Version = plistString(info, "CFBundleShortVersionString")
	bundle.Build = plistString(info, "CFBundleVersion")
	appex := filepath.Join(path, "Contents", "MacOS", "WeChatAppEx.app")
	appexInfo := filepath.Join(appex, "Contents", "Info.plist")
	if st, err := os.Stat(appexInfo); err == nil && st.Mode().IsRegular() {
		bundle.AppExPath = appex
		bundle.AppExBundleID = plistString(appexInfo, "CFBundleIdentifier")
		bundle.AppExExecutable = plistString(appexInfo, "CFBundleExecutable")
		bundle.AppExVersion = plistString(appexInfo, "CFBundleShortVersionString")
		bundle.AppExBuild = plistString(appexInfo, "CFBundleVersion")
		contents := filepath.Join(appex, "Contents")
		candidates := []struct{ role, path string }{
			{"Resources framework payload candidate (actual loaded image not verified)", filepath.Join(contents, "Resources", "WeChatAppEx Framework.framework", "Versions", "C", "WeChatAppEx Framework")},
			{"Frameworks same-name image candidate (role not verified)", filepath.Join(contents, "Frameworks", "WeChatAppEx Framework.framework", "Versions", "C", "WeChatAppEx Framework")},
		}
		for _, candidate := range candidates {
			engine := EngineFile{Role: candidate.role, Path: candidate.path, LoadStatus: "not observed; static bundle inventory only", Archs: []string{}}
			// Only the adjacent public versioned framework plist. These values
			// identify a bundle; they do not establish a runtime service name.
			frameworkInfo := filepath.Join(filepath.Dir(candidate.path), "Resources", "Info.plist")
			engine.BundleID = plistString(frameworkInfo, "CFBundleIdentifier")
			engine.Executable = plistString(frameworkInfo, "CFBundleExecutable")
			if st, err := os.Stat(candidate.path); err == nil && st.Mode().IsRegular() {
				engine.Exists = true
				engine.Bytes = st.Size()
				engine.Archs = machoArchitectures(candidate.path)
			}
			bundle.EngineCandidates = append(bundle.EngineCandidates, engine)
		}
	}
	return bundle
}

func plistString(path, key string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", key, "raw", "-o", "-", path)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func machoArchitectures(path string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/xcrun", "lipo", "-archs", path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return []string{}
	}
	text := strings.TrimSpace(string(out))
	if i := strings.LastIndex(text, "are: "); i >= 0 {
		text = text[i+5:]
	} else if i := strings.LastIndex(text, "architecture: "); i >= 0 {
		text = text[i+14:]
	}
	parts := strings.Fields(text)
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "arm64" || part == "x86_64" || part == "i386" || part == "arm64e" {
			result = append(result, part)
		}
	}
	return result
}

// OpenWeChat activates only the discovered public application bundle. It does
// not terminate or reconfigure the application.
func OpenWeChat(ctx context.Context) error {
	env := Discover()
	if !env.WeChat.Installed {
		return errors.New("未在 /Applications 或 ~/Applications 找到 WeChat.app；可通过 WMPF_WECHAT_APP 指定 bundle 路径")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/open", "-a", env.WeChat.Path)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("打开微信失败：%w：%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ValidateLoopbackEndpoint accepts only a URL containing a literal loopback IP
// and a supported local DevTools transport. DNS names are deliberately rejected.
func ValidateLoopbackEndpoint(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("请填写本机 DevTools endpoint")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss") {
		return errors.New("endpoint 必须是 http(s)/ws(s) 的本机 loopback URL，不接受凭据或远程主机")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return errors.New("为避免连接远程目标，仅允许 127.0.0.1 或 [::1] loopback endpoint")
	}
	return nil
}
