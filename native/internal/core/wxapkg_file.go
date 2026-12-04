package core

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"wmpfworkbench/internal/wxapkgfile"
)

func (s *Service) inspectOrExtractWxapkgFile(ctx context.Context, args map[string]any) (any, error) {
	action := strings.TrimSpace(str(args, "action"))
	if action == "" {
		action = "inspect"
	}
	input := strings.TrimSpace(str(args, "input_path"))
	if input == "" {
		return nil, errors.New("input_path 必须是用户显式选择的绝对文件或目录")
	}
	appID := strings.TrimSpace(str(args, "appid"))
	switch action {
	case "inspect":
		return wxapkgfile.InspectPathContext(ctx, input, appID)
	case "decrypt":
		out := strings.TrimSpace(str(args, "out_file"))
		if out == "" {
			return nil, errors.New("decrypt 需要 out_file：选择一个不存在的新明文 .wxapkg 文件路径")
		}
		info, err := wxapkgfile.DecryptToFileContext(ctx, input, appID, out)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "input_path": input, "output_file": out,
			"encrypted_input": info.Encrypted, "decrypted_bytes": info.DecryptedBytes,
			"appid_used": info.AppIDProvided,
			"note":       "只完成 V1MMWX 解密并另存到新包；尚未解包或源码反编译"}, nil
	case "extract":
		out := strings.TrimSpace(str(args, "out_dir"))
		if out == "" {
			return nil, errors.New("extract 需要 out_dir：选择一个尚不存在的新输出目录")
		}
		result, err := wxapkgfile.ExtractPathContext(ctx, input, out, appID)
		if err != nil {
			return nil, err
		}
		return result, nil
	default:
		return nil, fmt.Errorf("macOS wxapkg action 无效：%s（inspect/decrypt/extract）", action)
	}
}
