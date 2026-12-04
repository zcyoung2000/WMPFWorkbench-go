package mcpserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net/http"
	"strings"
	"time"
	"wmpfworkbench/contract"
	"wmpfworkbench/internal/core"
)

func result(value any, err error) *mcp.CallToolResult {
	if err != nil {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}
	}
	raw, e := json.Marshal(value)
	if e != nil {
		return result(nil, errors.New("结果编码失败"))
	}
	var structured map[string]any
	if json.Unmarshal(raw, &structured) != nil {
		return result(nil, errors.New("工具结果必须是对象"))
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}, StructuredContent: structured}
}

// shapeSearchTool rewrites the search tool's description and source enum for
// the current capability set. Without the sidecar the wechat option must not
// appear at all, so an agent never tries a source that cannot exist.
func shapeSearchTool(tool contract.Tool, wechatReady, offlineOnly bool) contract.Tool {
	var raw map[string]any
	if json.Unmarshal(tool.InputSchema, &raw) != nil {
		return tool
	}
	props, _ := raw["properties"].(map[string]any)
	if props == nil {
		return tool
	}
	source, _ := props["source"].(map[string]any)
	if source == nil {
		return tool
	}
	if offlineOnly {
		source["enum"] = []any{"offline", "local"}
		source["default"] = "offline"
		source["description"] = "offline/local=工作台本机索引；macOS 原生版不启用在线账号搜索"
		tool.Description = "仅搜索工作台自身的离线索引，不会扫描微信私有缓存或请求在线服务。"
	} else if wechatReady {
		source["enum"] = []any{"wechat", "yyb", "offline", "online", "local"}
		source["default"] = "wechat"
		source["description"] = "wechat=微信同源（默认，需 wx-search.exe）；yyb/online=应用宝；offline/local=本机索引"
		tool.Description = "搜索微信小程序/小游戏，返回 appid 供详情或启动使用。\nsource: wechat(微信同源，默认，需 wx-search.exe) / yyb(应用宝) / offline(本机索引)。\n结果缓存 10 分钟；limit 1–100（微信上限 50）。\n⚠ 联网来源使用真实账号，勿连续或批量调用，可能触发风控限制账号。\n细节见 resource wmpf://reference/search。"
	} else {
		source["enum"] = []any{"yyb", "offline", "online", "local"}
		source["default"] = "yyb"
		source["description"] = "yyb/online=应用宝；offline/local=本机索引"
		tool.Description = "搜索微信小程序/小游戏，返回 appid 供详情或启动使用。\nsource: yyb(应用宝，默认) / offline(本机索引)。\n结果缓存 10 分钟；limit 1–100。\n⚠ 联网来源使用真实账号，勿连续或批量调用，可能触发风控限制账号。\n细节见 resource wmpf://reference/search。"
	}
	if encoded, err := json.Marshal(raw); err == nil {
		tool.InputSchema = encoded
	}
	return tool
}

func shapeDarwinWxapkgTool(tool contract.Tool) contract.Tool {
	var schema map[string]any
	if json.Unmarshal(tool.InputSchema, &schema) != nil {
		return tool
	}
	schema["properties"] = map[string]any{
		"action":     map[string]any{"type": "string", "enum": []string{"inspect", "decrypt", "extract"}, "default": "inspect", "description": "inspect=检查包索引；decrypt=仅解密并另存新 wxapkg；extract=安全提取包内文件"},
		"input_path": map[string]any{"type": "string", "description": "用户明确选择的绝对 .wxapkg 文件，或直接包含 .wxapkg 副本的目录；不扫描微信缓存"},
		"appid":      map[string]any{"type": "string", "description": "仅对 V1MMWX 加密包必需，用于派生本地解密密钥；不是网站应用 ID"},
		"out_file":   map[string]any{"type": "string", "description": "action=decrypt 时的新绝对文件路径；目标必须不存在"},
		"out_dir":    map[string]any{"type": "string", "description": "action=extract 时的新绝对目录路径；目标必须不存在"},
	}
	schema["required"] = []string{"input_path"}
	schema["additionalProperties"] = false
	if encoded, err := json.Marshal(schema); err == nil {
		tool.InputSchema = encoded
	}
	tool.Description = "macOS 显式输入包工具：inspect 检查用户选定的 .wxapkg 文件/目录；decrypt 需要 AppID，仅解密 V1MMWX 并另存到不存在的新文件；extract 安全提取索引文件到不存在的新目录。目录输入只读顶层 .wxapkg，不递归。不会扫描运行中的微信、runtime-profile、聊天/登录缓存。提取内容不是源码反编译或工程恢复；分别看 decrypt/unpack/source_restoration 字段。"
	return tool
}

func retired(name string) string {
	switch name {
	case "source_export", "dump_source", "dump_source_via_cdp":
		return "Tool retired; refresh tools/list. Use decrypt_wxapkg for package source, get_app_detail/index for local materials, cdp_scripts for reported scripts."
	case "sdk_abi_notes", "xweb_relay_contract", "netlog_trigger_spec":
		return "Reference moved to MCP resources; refresh resources/list"
	case "search_local_mini_programs", "rebuild_index", "browse_indexed", "index_stats", "list_packages", "host_status", "runtime_sessions", "list_running", "cdp_enable", "cdp_get_script_source", "netlog_find_existing", "netlog_summarize", "netlog_api_surface":
		return "Tool retired; refresh tools/list"
	}
	return ""
}
func New(c *core.Service) (*mcp.Server, error) {
	tools, resources, err := contract.Catalog()
	if err != nil {
		return nil, err
	}
	// The wechat source only exists when the optional sidecar is installed.
	wechatReady := c != nil && c.WechatSearchAvailable()
	s := mcp.NewServer(&mcp.Implementation{Name: "wmpf", Version: "0.1.0-native"}, &mcp.ServerOptions{HasTools: true, HasResources: true})
	for _, frozen := range tools {
		tool := frozen
		if c != nil && !c.ToolAvailable(tool.Name) {
			continue
		}
		if tool.Name == "search_mini_programs" {
			tool = shapeSearchTool(tool, wechatReady, c != nil && c.OfflineSearchOnly())
		}
		if tool.Name == "decrypt_wxapkg" && c != nil && c.OfflineSearchOnly() {
			tool = shapeDarwinWxapkgTool(tool)
		}
		var schema jsonschema.Schema
		if err = json.Unmarshal(tool.InputSchema, &schema); err != nil {
			return nil, err
		}
		resolved, err := schema.Resolve(nil)
		if err != nil {
			return nil, err
		}
		s.AddTool(&mcp.Tool{Name: tool.Name, Description: tool.Description, InputSchema: tool.InputSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args map[string]any
			raw := req.Params.Arguments
			if len(raw) == 0 {
				raw = []byte("{}")
			}
			if json.Unmarshal(raw, &args) != nil || args == nil {
				return result(nil, errors.New("arguments 必须是对象")), nil
			}
			if err := resolved.Validate(args); err != nil {
				return result(nil, errors.New("工具参数类型、必填字段或枚举值不正确")), nil
			}
			// Apply the frozen defaults without re-inferring a schema from Go structs.
			var data map[string]any
			json.Unmarshal(tool.InputSchema, &data)
			props, _ := data["properties"].(map[string]any)
			for key, v := range props {
				if _, exists := args[key]; !exists {
					if p, ok := v.(map[string]any); ok {
						if value, ok := p["default"]; ok {
							args[key] = value
						}
					}
				}
			}
			// All tools return promptly: export_mini_program only enqueues a
			// task and export_status is a quick poll, so no long special-case.
			ctx, cancel := context.WithTimeout(ctx, 100*time.Second)
			defer cancel()
			value, err := c.Call(ctx, tool.Name, args)
			return result(value, err), nil
		})
	}
	for _, entry := range resources {
		r := entry
		if c != nil && !c.ResourceAvailable(r.URI) {
			continue
		}
		s.AddResource(&mcp.Resource{Name: r.Name, URI: r.URI, Title: r.Title, Description: r.Description, MIMEType: r.MIMEType}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			value, err := c.Resource(r.URI)
			if err != nil {
				return nil, err
			}
			raw, err := json.Marshal(value)
			if err != nil {
				return nil, err
			}
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: r.URI, MIMEType: r.MIMEType, Text: string(raw)}}}, nil
		})
	}
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				call, ok := req.(*mcp.CallToolRequest)
				if !ok {
					return nil, errors.New("invalid tools/call")
				}
				if message := retired(call.Params.Name); message != "" {
					return result(nil, errors.New(message)), nil
				}
				if !c.Config.Enabled(call.Params.Name) {
					return result(nil, errors.New("Tool disabled by desktop configuration: "+call.Params.Name)), nil
				}
			}
			value, err := next(ctx, method, req)
			if method == "tools/list" && err == nil {
				if list, ok := value.(*mcp.ListToolsResult); ok {
					filtered := []*mcp.Tool{}
					for _, tool := range list.Tools {
						if c.ToolAvailable(tool.Name) && c.Config.Enabled(tool.Name) {
							filtered = append(filtered, tool)
						}
					}
					copy := *list
					copy.Tools = filtered
					return &copy, nil
				}
			}
			return value, err
		}
	})
	return s, nil
}
func HTTP(c *core.Service, s *mcp.Server, token string, shutdown func()) (http.Handler, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("desktop MCP access token missing")
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil))
	write := func(w http.ResponseWriter, value any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(value)
	}
	mux.HandleFunc("GET /console/health", func(w http.ResponseWriter, r *http.Request) {
		tools, _, _ := contract.Catalog()
		count := 0
		for _, t := range tools {
			if c.ToolAvailable(t.Name) && c.Config.Enabled(t.Name) {
				count++
			}
		}
		write(w, map[string]any{"ok": true, "tools": count, "service": "wmpf-console"})
	})
	mux.HandleFunc("GET /console/tools", func(w http.ResponseWriter, r *http.Request) {
		tools, _, _ := contract.Catalog()
		rows := []any{}
		for _, t := range tools {
			if !c.ToolAvailable(t.Name) {
				continue
			}
			tool := t
			if tool.Name == "search_mini_programs" {
				tool = shapeSearchTool(tool, c.WechatSearchAvailable(), c.OfflineSearchOnly())
			}
			if tool.Name == "decrypt_wxapkg" && c.OfflineSearchOnly() {
				tool = shapeDarwinWxapkgTool(tool)
			}
			rows = append(rows, map[string]any{"name": tool.Name, "description": tool.Description, "inputSchema": tool.InputSchema, "enabled": c.Config.Enabled(tool.Name)})
		}
		write(w, map[string]any{"tools": rows})
	})
	mux.HandleFunc("GET /console/sessions", func(w http.ResponseWriter, r *http.Request) { write(w, map[string]any{"sessions": c.Sessions()}) })
	mux.HandleFunc("POST /console/shutdown", func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{"stopping": true})
		if shutdown != nil {
			go shutdown()
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}
