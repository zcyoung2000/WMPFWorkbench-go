package opensdk

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Config contains routing only. Website secrets and long-lived tokens must stay
// on the business backend; the authenticated HTTPS launch page requests tickets.
type Config struct {
	Origin         string `json:"origin"`
	TicketEndpoint string `json:"ticket_endpoint"`
	LaunchPage     string `json:"launch_page"`
	WebsiteAppID   string `json:"website_app_id"`
	OriginalID     string `json:"original_id"`
	Path           string `json:"path"`
}

type Request struct {
	Version        int    `json:"version"`
	AppID          string `json:"appid"`
	UserName       string `json:"userName"`
	Path           string `json:"path,omitempty"`
	TicketEndpoint string `json:"ticket_endpoint"`
}

type Result struct {
	Stage      string `json:"stage"`
	Origin     string `json:"origin"`
	Target     string `json:"target_original_id"`
	HandoffURL string `json:"-"`
	SDKResult  string `json:"sdk_result"`
	Message    string `json:"message"`
}

var websiteAppIDPattern = regexp.MustCompile(`^wx[0-9a-f]{16}$`)
var originalIDPattern = regexp.MustCompile(`^gh_[A-Za-z0-9_-]{1,128}$`)

func ValidateConfig(c Config) error {
	origin, err := parseOrigin(c.Origin)
	if err != nil {
		return err
	}
	if _, err := resolveSameOrigin(origin, c.TicketEndpoint); err != nil {
		return fmt.Errorf("ticket endpoint: %w", err)
	}
	if _, err := resolveSameOrigin(origin, c.LaunchPage); err != nil {
		return fmt.Errorf("launch page: %w", err)
	}
	if !websiteAppIDPattern.MatchString(strings.TrimSpace(c.WebsiteAppID)) {
		return errors.New("网站应用 AppID 必须为 wx 加 16 位小写十六进制字符")
	}
	if !originalIDPattern.MatchString(strings.TrimSpace(c.OriginalID)) {
		return errors.New("目标必须填写经核实的小程序原始 ID（gh_…），不能填网站 AppID")
	}
	if len(c.Path) > 2048 || strings.ContainsAny(c.Path, "\r\n\x00") {
		return errors.New("启动路径无效或超过 2048 字符")
	}
	return nil
}

func parseOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, errors.New("业务 origin 必须是纯 HTTPS origin，例如 https://mini.example.com；不能包含路径、查询、片段或凭据")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || strings.Contains(host, "%") || strings.EqualFold(host, "localhost") || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return nil, errors.New("业务 origin 必须使用公开 HTTPS 主机名，不能使用本地地址")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return nil, errors.New("业务 origin 必须是语法有效的完整域名；是否登记或获权需由业务方单独确认")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, errors.New("业务 origin 主机名格式无效")
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return nil, errors.New("业务 origin 主机名必须使用 ASCII DNS 标签（国际化域名请使用 punycode）")
			}
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil, errors.New("业务 origin 必须使用已登记的 HTTPS 域名，不能使用 IP 地址")
	}
	if u.Port() != "" && u.Port() != "443" {
		return nil, errors.New("业务 origin 只接受标准 HTTPS 端口 443")
	}
	u.Host = host
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "", "", "", ""
	return u, nil
}

func resolveSameOrigin(origin *url.URL, raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n\x00") || strings.ContainsAny(raw, "?#") {
		return nil, errors.New("必须填写无查询参数的同源绝对路径；不得包含片段或查询参数")
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return nil, errors.New("必须是以单个 / 开头的同源 HTTPS 路径，不得包含主机或片段")
	}
	if strings.Contains(u.Path, "\\") || strings.Contains(u.Path, "..") {
		return nil, errors.New("路径不能包含反斜杠或路径穿越片段")
	}
	resolved := *origin
	resolved.Path, resolved.RawPath, resolved.RawQuery = u.Path, u.RawPath, u.RawQuery
	return &resolved, nil
}

// BuildHandoffURL returns an HTTPS page URL with non-secret launch parameters
// in a fragment. The fragment never goes into the HTTP request. The hosted page
// must immediately erase it, fetch its own short-lived ticket, and call SDK.
func BuildHandoffURL(c Config) (string, error) {
	if err := ValidateConfig(c); err != nil {
		return "", err
	}
	origin, _ := parseOrigin(c.Origin)
	page, _ := resolveSameOrigin(origin, c.LaunchPage)
	endpoint, _ := resolveSameOrigin(origin, c.TicketEndpoint)
	payload := Request{
		Version: 1, AppID: strings.TrimSpace(c.WebsiteAppID), UserName: strings.TrimSpace(c.OriginalID),
		Path: c.Path, TicketEndpoint: endpoint.RequestURI(),
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("编码启动交接失败: %w", err)
	}
	page.Fragment = "wmpf_launch=" + base64.RawURLEncoding.EncodeToString(encoded)
	return page.String(), nil
}

func Launch(c Config) (Result, error) {
	handoff, err := BuildHandoffURL(c)
	if err != nil {
		return Result{}, err
	}
	origin, _ := parseOrigin(c.Origin)
	return Result{
		Stage: "https_page_handoff_ready", Origin: origin.String(), Target: strings.TrimSpace(c.OriginalID),
		HandoffURL: handoff, SDKResult: "not_observed",
		Message: "已生成获权 HTTPS 页面交接；页面必须先清除 URL fragment、以当前浏览器登录态向同源服务端申请一次性 ticket，再调用官方 SDK。工作台不会把 ticket 放进 URL，也不能观察页面 SDK 返回、目标身份或首屏。",
	}, nil
}
