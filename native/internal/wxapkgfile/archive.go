// Package wxapkgfile inspects and extracts only user-selected wxapkg copies.
// It never searches WeChat data directories or performs source decompilation.
package wxapkgfile

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	maxPackageBytes       = int64(512 << 20)
	maxPackageFiles       = uint32(100_000)
	maxMemberNameBytes    = uint32(4096)
	maxBatchPackages      = 100
	maxDirectoryEntries   = 10_000
	maxBatchEntries       = 100_000
	maxVisibleEntries     = 512
	maxExtractedBatchSize = uint64(512 << 20)
	fixedHeaderBytes      = uint64(14)
	v1Header              = "V1MMWX"
	v1BlockBytes          = 1024
)

type Entry struct {
	Name   string `json:"name"`
	Offset uint64 `json:"offset"`
	Bytes  uint64 `json:"bytes"`
}

type PackageInfo struct {
	Path             string  `json:"path"`
	Bytes            int64   `json:"bytes"`
	Encrypted        bool    `json:"encrypted"`
	DecryptedInTemp  bool    `json:"decrypted_in_temp"`
	DecryptedBytes   int64   `json:"decrypted_bytes,omitempty"`
	AppIDRequired    bool    `json:"appid_required"`
	AppIDProvided    bool    `json:"appid_provided"`
	Info1            uint32  `json:"info1"`
	IndexBytes       uint32  `json:"index_bytes"`
	BodyBytes        uint32  `json:"body_bytes"`
	EntryCount       int     `json:"entry_count"`
	ExtractedBytes   uint64  `json:"extracted_bytes"`
	EntriesTruncated bool    `json:"entries_truncated,omitempty"`
	Entries          []Entry `json:"entries,omitempty"`
	Error            string  `json:"error,omitempty"`
}

type Inspection struct {
	InputPath string        `json:"input_path"`
	IsDir     bool          `json:"is_directory"`
	Packages  []PackageInfo `json:"packages"`
	Note      string        `json:"note"`
}

type ExtractedPackage struct {
	SourcePath     string   `json:"source_path"`
	OutputDir      string   `json:"output_dir"`
	Encrypted      bool     `json:"encrypted"`
	Decrypted      bool     `json:"decrypted"`
	Files          []string `json:"files"`
	FilesTruncated bool     `json:"files_truncated,omitempty"`
	Bytes          uint64   `json:"bytes"`
}

type Extraction struct {
	InputPath string             `json:"input_path"`
	OutputDir string             `json:"output_dir"`
	Packages  []ExtractedPackage `json:"packages"`
	Files     int                `json:"files"`
	Bytes     uint64             `json:"bytes"`
	Decrypt   string             `json:"decrypt"`
	Unpack    string             `json:"unpack"`
	Restore   string             `json:"source_restoration"`
}

type Archive struct {
	file     *os.File
	tempPath string
	info     PackageInfo
}

func (a *Archive) Info() PackageInfo {
	out := a.info
	if len(out.Entries) > maxVisibleEntries {
		out.Entries = append([]Entry(nil), out.Entries[:maxVisibleEntries]...)
		out.EntriesTruncated = true
	} else {
		out.Entries = append([]Entry(nil), out.Entries...)
	}
	return out
}

func (a *Archive) Close() error {
	if a == nil {
		return nil
	}
	var err error
	if a.file != nil {
		err = a.file.Close()
		a.file = nil
	}
	if a.tempPath != "" {
		if removeErr := os.Remove(a.tempPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		} else {
			a.tempPath = ""
		}
	}
	return err
}

// Open opens an absolute, regular, non-symlink file selected by the user.
// V1MMWX inputs require the caller-supplied wx AppID; decrypted bytes are
// written only to a private temporary file and removed by Close.
func Open(inputPath, appID string) (*Archive, error) {
	return OpenContext(context.Background(), inputPath, appID)
}

func OpenContext(ctx context.Context, inputPath, appID string) (*Archive, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(inputPath) {
		return nil, errors.New("输入路径必须是绝对路径")
	}
	lst, err := os.Lstat(inputPath)
	if err != nil {
		return nil, fmt.Errorf("读取输入失败：%w", err)
	}
	if !lst.Mode().IsRegular() {
		return nil, errors.New("输入必须是普通文件；不接受符号链接、设备文件或目录")
	}
	if lst.Size() < int64(fixedHeaderBytes) || lst.Size() > maxPackageBytes {
		return nil, fmt.Errorf("包文件大小需在 %d 字节至 %d MiB 之间", fixedHeaderBytes, maxPackageBytes>>20)
	}
	f, err := os.Open(inputPath)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(lst, st) {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("输入文件在打开时发生变化")
	}

	var first [6]byte
	if _, err := f.ReadAt(first[:], 0); err != nil {
		f.Close()
		return nil, fmt.Errorf("读取包标记失败：%w", err)
	}
	info := PackageInfo{Path: inputPath, Bytes: st.Size(), Encrypted: string(first[:]) == v1Header}
	active := f
	tempPath := ""
	if info.Encrypted {
		info.AppIDRequired = true
		if !validAppID(appID) {
			f.Close()
			return nil, errors.New("检测到 V1MMWX 加密包；请提供 wx+16 位小写十六进制 AppID 才能离线解密")
		}
		if st.Size() < 6+v1BlockBytes {
			f.Close()
			return nil, errors.New("V1MMWX 加密头被截断")
		}
		tempPath, err = decryptToPrivateTemp(ctx, f, st.Size(), appID)
		f.Close()
		if err != nil {
			return nil, err
		}
		active, err = os.Open(tempPath)
		if err != nil {
			os.Remove(tempPath)
			return nil, err
		}
		info.DecryptedInTemp = true
		info.AppIDProvided = true
	}
	info.Path = inputPath
	activeStat, err := active.Stat()
	if err != nil {
		active.Close()
		if tempPath != "" {
			os.Remove(tempPath)
		}
		return nil, err
	}
	if tempPath != "" {
		info.DecryptedBytes = activeStat.Size()
	}
	if err := parseIndex(ctx, active, activeStat.Size(), &info); err != nil {
		active.Close()
		if tempPath != "" {
			os.Remove(tempPath)
		}
		return nil, err
	}
	return &Archive{file: active, tempPath: tempPath, info: info}, nil
}

// decryptToPrivateTemp is a bounded port of the repository's MIT-licensed
// KillWxapkg V1MMWX transform (vendor/KillWxapkg/internal/decrypt). It uses
// the documented-in-source AppID-derived key and does not touch the input.
func decryptToPrivateTemp(ctx context.Context, input *os.File, inputSize int64, appID string) (string, error) {
	key, err := pbkdf2.Key(sha1.New, appID, []byte("saltiest"), 1000, 32)
	if err != nil {
		return "", fmt.Errorf("派生解密密钥失败：%w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	ciphertext := make([]byte, v1BlockBytes)
	if _, err := input.ReadAt(ciphertext, 6); err != nil {
		return "", fmt.Errorf("V1MMWX AES 区段不完整：%w", err)
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, []byte("the iv: 16 bytes")).CryptBlocks(plain, ciphertext)
	tmp, err := os.CreateTemp("", "wmpf-wxapkg-decrypted-*.wxapkg")
	if err != nil {
		return "", fmt.Errorf("创建私有临时解密文件失败：%w", err)
	}
	path := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(path)
		}
	}()
	if _, err := tmp.Write(plain[:len(plain)-1]); err != nil {
		return "", err
	}
	xorKey := appID[len(appID)-2]
	buf := make([]byte, 64<<10)
	for off := int64(6 + v1BlockBytes); off < inputSize; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n := int64(len(buf))
		if remaining := inputSize - off; remaining < n {
			n = remaining
		}
		read := buf[:int(n)]
		if _, err := input.ReadAt(read, off); err != nil {
			return "", fmt.Errorf("V1MMWX 异或区段不完整：%w", err)
		}
		for i := range read {
			read[i] ^= xorKey
		}
		if _, err := tmp.Write(read); err != nil {
			return "", err
		}
		off += n
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	ok = true
	return path, nil
}

func parseIndex(ctx context.Context, f *os.File, fileSize int64, info *PackageInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var header [fixedHeaderBytes]byte
	if _, err := f.ReadAt(header[:], 0); err != nil {
		return fmt.Errorf("包头不完整：%w", err)
	}
	if header[0] != 0xBE || header[13] != 0xED {
		return errors.New("不是可识别的明文 wxapkg（需要 BE…ED 标记）")
	}
	info1 := binary.BigEndian.Uint32(header[1:5])
	indexBytes := binary.BigEndian.Uint32(header[5:9])
	bodyBytes := binary.BigEndian.Uint32(header[9:13])
	if uint64(fixedHeaderBytes)+uint64(indexBytes)+uint64(bodyBytes) != uint64(fileSize) {
		return errors.New("索引段/数据段长度与包文件长度不一致")
	}
	if indexBytes < 4 {
		return errors.New("索引段短于文件数量字段")
	}
	var countRaw [4]byte
	if _, err := f.ReadAt(countRaw[:], int64(fixedHeaderBytes)); err != nil {
		return fmt.Errorf("文件数量字段不完整：%w", err)
	}
	count := binary.BigEndian.Uint32(countRaw[:])
	if count > maxPackageFiles {
		return fmt.Errorf("包内文件数超限：%d > %d", count, maxPackageFiles)
	}
	indexEnd := fixedHeaderBytes + uint64(indexBytes)
	bodyEnd := indexEnd + uint64(bodyBytes)
	pos := fixedHeaderBytes + 4
	entries := make([]Entry, 0, int(count))
	seen := make(map[string]struct{}, int(count))
	var total uint64
	for i := uint32(0); i < count; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if pos+4 > indexEnd {
			return fmt.Errorf("第 %d 个索引项缺少名称长度", i)
		}
		var lengthRaw [4]byte
		if _, err := f.ReadAt(lengthRaw[:], int64(pos)); err != nil {
			return fmt.Errorf("第 %d 个索引项名称长度读取失败：%w", i, err)
		}
		nameLen := binary.BigEndian.Uint32(lengthRaw[:])
		pos += 4
		if nameLen == 0 || nameLen > maxMemberNameBytes {
			return fmt.Errorf("第 %d 个索引项名称长度不合法：%d", i, nameLen)
		}
		if pos+uint64(nameLen)+8 > indexEnd {
			return fmt.Errorf("第 %d 个索引项超出索引段", i)
		}
		nameBytes := make([]byte, int(nameLen))
		if _, err := f.ReadAt(nameBytes, int64(pos)); err != nil {
			return fmt.Errorf("第 %d 个索引项名称不完整：%w", i, err)
		}
		name := string(nameBytes)
		if !utf8.ValidString(name) {
			return fmt.Errorf("第 %d 个索引项名称不是 UTF-8", i)
		}
		clean, err := CleanMemberName(name)
		if err != nil {
			return fmt.Errorf("第 %d 个索引项路径不安全：%w", i, err)
		}
		key := strings.ToLower(clean)
		if _, exists := seen[key]; exists {
			return fmt.Errorf("包内存在重复或大小写冲突的文件名：%s", clean)
		}
		seen[key] = struct{}{}
		pos += uint64(nameLen)
		var numbers [8]byte
		if _, err := f.ReadAt(numbers[:], int64(pos)); err != nil {
			return fmt.Errorf("第 %d 个索引项偏移或大小不完整：%w", i, err)
		}
		offset := uint64(binary.BigEndian.Uint32(numbers[:4]))
		size := uint64(binary.BigEndian.Uint32(numbers[4:]))
		pos += 8
		end := offset + size
		if end < offset || offset < indexEnd || end > bodyEnd {
			return fmt.Errorf("文件 %s 的数据区间超出包体", clean)
		}
		if total > maxExtractedBatchSize-size {
			return errors.New("包内解包后文件总量超过 512 MiB 限制")
		}
		total += size
		entries = append(entries, Entry{Name: clean, Offset: offset, Bytes: size})
	}
	if pos != indexEnd {
		return fmt.Errorf("索引项数量/长度不匹配：解析到 %d，索引结束位置 %d", pos, indexEnd)
	}
	if indexEnd+uint64(bodyBytes) != bodyEnd || bodyEnd != uint64(fileSize) {
		return errors.New("包体边界不一致")
	}
	info.Info1 = info1
	info.IndexBytes = indexBytes
	info.BodyBytes = bodyBytes
	info.EntryCount = len(entries)
	info.ExtractedBytes = total
	info.Entries = entries
	return nil
}

// CleanMemberName converts the common leading-slash convention to a relative
// slash path and rejects traversal, volume, and platform-separator ambiguities.
func CleanMemberName(raw string) (string, error) {
	if raw == "" || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return "", errors.New("空名称、NUL 或无效 UTF-8")
	}
	if strings.Contains(raw, `\`) || strings.Contains(raw, ":") {
		return "", errors.New("反斜杠和卷标路径不接受")
	}
	for _, segment := range strings.Split(strings.TrimLeft(raw, "/"), "/") {
		if segment == ".." {
			return "", errors.New("路径包含 .. 段")
		}
	}
	trimmed := strings.TrimLeft(raw, "/")
	clean := path.Clean(trimmed)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", errors.New("路径不是包根目录下的文件")
	}
	return clean, nil
}

func InspectPath(inputPath, appID string) (Inspection, error) {
	return InspectPathContext(context.Background(), inputPath, appID)
}

func InspectPathContext(ctx context.Context, inputPath, appID string) (Inspection, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Inspection{}, err
	}
	if !filepath.IsAbs(inputPath) {
		return Inspection{}, errors.New("输入路径必须是绝对路径")
	}
	st, err := os.Lstat(inputPath)
	if err != nil {
		return Inspection{}, err
	}
	inspection := Inspection{InputPath: inputPath, Packages: []PackageInfo{}, Note: "只检查用户显式选择的包副本；解密到临时文件后自动删除，解包不是源码反编译"}
	paths := []string{}
	if st.Mode().IsRegular() {
		paths = []string{inputPath}
	} else if st.IsDir() {
		inspection.IsDir = true
		dir, err := os.Open(inputPath)
		if err != nil {
			return inspection, err
		}
		defer dir.Close()
		readEntries := 0
		for {
			if err := ctx.Err(); err != nil {
				return inspection, err
			}
			batch, readErr := dir.ReadDir(256)
			for _, entry := range batch {
				if err := ctx.Err(); err != nil {
					return inspection, err
				}
				readEntries++
				if readEntries > maxDirectoryEntries {
					return inspection, fmt.Errorf("所选目录包含超过 %d 个直接条目；请缩小输入范围", maxDirectoryEntries)
				}
				if !strings.EqualFold(filepath.Ext(entry.Name()), ".wxapkg") {
					continue
				}
				if !entry.Type().IsRegular() {
					if entry.Type()&os.ModeSymlink != 0 {
						inspection.Packages = append(inspection.Packages, PackageInfo{Path: filepath.Join(inputPath, entry.Name()), Error: "符号链接包不接受"})
					}
					continue
				}
				paths = append(paths, filepath.Join(inputPath, entry.Name()))
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				return inspection, readErr
			}
		}
		sort.Strings(paths)
		if len(paths) > maxBatchPackages {
			return inspection, fmt.Errorf("目录中 .wxapkg 数量超过 %d", maxBatchPackages)
		}
	} else {
		return inspection, errors.New("输入必须是普通 .wxapkg 文件或用户明确选择的目录")
	}
	if len(paths) == 0 && len(inspection.Packages) == 0 {
		return inspection, errors.New("未在所选位置找到直接包含的 .wxapkg 文件")
	}
	var totalEntries uint64
	var totalInputBytes int64
	for _, file := range paths {
		if err := ctx.Err(); err != nil {
			return inspection, err
		}
		st, err := os.Lstat(file)
		if err != nil {
			return inspection, err
		}
		if st.Size() > maxPackageBytes || totalInputBytes > maxPackageBytes-st.Size() {
			return inspection, errors.New("所选包文件合计超过 512 MiB 限制")
		}
		totalInputBytes += st.Size()
		archive, err := OpenContext(ctx, file, appID)
		if err != nil {
			if ctx.Err() != nil {
				return inspection, ctx.Err()
			}
			inspection.Packages = append(inspection.Packages, PackageInfo{Path: file, Error: err.Error()})
			continue
		}
		packageInfo := archive.Info()
		closeErr := archive.Close()
		if closeErr != nil {
			return inspection, fmt.Errorf("清理解密临时文件失败：%w", closeErr)
		}
		if totalEntries > maxBatchEntries-uint64(packageInfo.EntryCount) {
			return inspection, fmt.Errorf("所选包总文件条目超过 %d", maxBatchEntries)
		}
		totalEntries += uint64(packageInfo.EntryCount)
		inspection.Packages = append(inspection.Packages, packageInfo)
	}
	return inspection, nil
}

func ExtractPath(inputPath, outputPath, appID string) (Extraction, error) {
	return ExtractPathContext(context.Background(), inputPath, outputPath, appID)
}

func ExtractPathContext(ctx context.Context, inputPath, outputPath, appID string) (Extraction, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Extraction{}, err
	}
	inspection, err := InspectPathContext(ctx, inputPath, appID)
	if err != nil {
		return Extraction{}, err
	}
	if !filepath.IsAbs(outputPath) {
		return Extraction{}, errors.New("输出路径必须是绝对路径")
	}
	valid := []PackageInfo{}
	var total uint64
	for _, info := range inspection.Packages {
		if err := ctx.Err(); err != nil {
			return Extraction{}, err
		}
		if info.Error != "" {
			return Extraction{}, fmt.Errorf("%s：%s", filepath.Base(info.Path), info.Error)
		}
		if total > maxExtractedBatchSize-info.ExtractedBytes {
			return Extraction{}, errors.New("本次解包预计总量超过 512 MiB 限制")
		}
		total += info.ExtractedBytes
		valid = append(valid, info)
	}
	if len(valid) == 0 {
		return Extraction{}, errors.New("没有可解包的有效包")
	}
	parent := filepath.Dir(outputPath)
	name := filepath.Base(outputPath)
	if name == "." || name == ".." || name == string(filepath.Separator) || name == "" {
		return Extraction{}, errors.New("输出目录名无效")
	}
	parentReal, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return Extraction{}, fmt.Errorf("输出父目录必须已存在：%w", err)
	}
	parentInfo, err := os.Stat(parentReal)
	if err != nil || !parentInfo.IsDir() {
		return Extraction{}, errors.New("输出父路径不是目录")
	}
	outputReal := filepath.Join(parentReal, name)
	if _, err := os.Lstat(outputReal); err == nil {
		return Extraction{}, errors.New("输出目录已存在；不会覆盖或合并已有文件")
	} else if !errors.Is(err, os.ErrNotExist) {
		return Extraction{}, err
	}
	if err := os.Mkdir(outputReal, 0700); err != nil {
		return Extraction{}, fmt.Errorf("创建新输出目录失败：%w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(outputReal)
		}
	}()
	result := Extraction{InputPath: inputPath, OutputDir: outputReal, Packages: []ExtractedPackage{}, Decrypt: "V1MMWX 如需 AppID 则解密到私有临时文件并清理；本次输出不保留中间密文/明文包", Unpack: "仅按包索引提取原始文件字节", Restore: "未执行源码反编译或恢复工程结构"}
	for i, info := range valid {
		if err := ctx.Err(); err != nil {
			return Extraction{}, err
		}
		archive, err := OpenContext(ctx, info.Path, appID)
		if err != nil {
			if ctx.Err() != nil {
				return Extraction{}, ctx.Err()
			}
			return Extraction{}, fmt.Errorf("重新打开包失败：%w", err)
		}
		folder := outputReal
		if inspection.IsDir {
			base := strings.TrimSuffix(filepath.Base(info.Path), filepath.Ext(info.Path))
			base = safeOutputComponent(base)
			folder = filepath.Join(outputReal, fmt.Sprintf("%03d-%s", i+1, base))
			if err := os.Mkdir(folder, 0700); err != nil {
				archive.Close()
				return Extraction{}, err
			}
		}
		files, size, extractErr := archive.extractInto(ctx, folder)
		encrypted := archive.info.Encrypted
		decrypted := archive.info.DecryptedInTemp
		closeErr := archive.Close()
		if extractErr != nil || closeErr != nil {
			return Extraction{}, errors.Join(extractErr, closeErr)
		}
		visibleFiles := files
		filesTruncated := false
		if len(visibleFiles) > maxVisibleEntries {
			visibleFiles = visibleFiles[:maxVisibleEntries]
			filesTruncated = true
		}
		result.Files += len(files)
		result.Bytes += size
		result.Packages = append(result.Packages, ExtractedPackage{SourcePath: info.Path, OutputDir: folder, Encrypted: encrypted, Decrypted: decrypted, Files: append([]string(nil), visibleFiles...), FilesTruncated: filesTruncated, Bytes: size})
	}
	cleanup = false
	return result, nil
}

func (a *Archive) extractInto(ctx context.Context, root string) ([]string, uint64, error) {
	if a == nil || a.file == nil {
		return nil, 0, errors.New("包读取器已关闭")
	}
	files := make([]string, 0, len(a.info.Entries))
	var written uint64
	for _, entry := range a.info.Entries {
		if err := ctx.Err(); err != nil {
			return nil, written, err
		}
		target := filepath.Join(root, filepath.FromSlash(entry.Name))
		rel, err := filepath.Rel(root, target)
		if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, written, fmt.Errorf("拒绝包内路径：%s", entry.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return nil, written, err
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, written, fmt.Errorf("创建 %s 失败：%w", entry.Name, err)
		}
		n, copyErr := copyNContext(ctx, out, io.NewSectionReader(a.file, int64(entry.Offset), int64(entry.Bytes)), int64(entry.Bytes))
		closeErr := out.Close()
		if copyErr != nil {
			return nil, written, fmt.Errorf("写入 %s 失败：%w", entry.Name, copyErr)
		}
		if closeErr != nil {
			return nil, written, fmt.Errorf("关闭 %s 失败：%w", entry.Name, closeErr)
		}
		if uint64(n) != entry.Bytes {
			return nil, written, fmt.Errorf("写入 %s 字节数不匹配", entry.Name)
		}
		written += entry.Bytes
		files = append(files, entry.Name)
	}
	return files, written, nil
}

func copyNContext(ctx context.Context, dst io.Writer, src io.Reader, count int64) (int64, error) {
	if count < 0 {
		return 0, errors.New("负数复制长度")
	}
	reader := &contextReader{ctx: ctx, reader: src}
	return io.CopyN(dst, reader, count)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func DecryptToFile(inputPath, appID, outputPath string) (PackageInfo, error) {
	return DecryptToFileContext(context.Background(), inputPath, appID, outputPath)
}

func DecryptToFileContext(ctx context.Context, inputPath, appID, outputPath string) (info PackageInfo, retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	archive, err := OpenContext(ctx, inputPath, appID)
	if err != nil {
		return PackageInfo{}, err
	}
	createdPath := ""
	defer func() {
		if closeErr := archive.Close(); closeErr != nil {
			if createdPath != "" {
				_ = os.Remove(createdPath)
			}
			retErr = errors.Join(retErr, fmt.Errorf("清理解密临时文件失败：%w", closeErr))
		}
	}()
	if !archive.info.Encrypted {
		return PackageInfo{}, errors.New("输入已经是明文 wxapkg；decrypt 动作只接受 V1MMWX 包")
	}
	if !filepath.IsAbs(outputPath) {
		return PackageInfo{}, errors.New("明文包输出路径必须是绝对路径")
	}
	parent := filepath.Dir(outputPath)
	name := filepath.Base(outputPath)
	if name == "" || name == "." || name == ".." || name == string(filepath.Separator) || !strings.EqualFold(filepath.Ext(name), ".wxapkg") {
		return PackageInfo{}, errors.New("明文包输出必须是一个带 .wxapkg 扩展名的新文件")
	}
	parentReal, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return PackageInfo{}, fmt.Errorf("输出父目录必须已存在：%w", err)
	}
	st, err := os.Stat(parentReal)
	if err != nil || !st.IsDir() {
		return PackageInfo{}, errors.New("明文包输出父路径不是目录")
	}
	dest := filepath.Join(parentReal, name)
	if filepath.Clean(dest) == filepath.Clean(inputPath) {
		return PackageInfo{}, errors.New("不允许覆盖输入包")
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return PackageInfo{}, fmt.Errorf("创建明文包失败（已存在时不会覆盖）：%w", err)
	}
	createdPath = dest
	_, copyErr := copyNContext(ctx, out, archive.file, archiveSize(archive.file))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		os.Remove(dest)
		createdPath = ""
		return PackageInfo{}, errors.Join(copyErr, closeErr)
	}
	info = archive.Info()
	info.Path = dest
	info.DecryptedBytes = archiveSize(archive.file)
	return info, nil
}

func archiveSize(f *os.File) int64 {
	if f == nil {
		return 0
	}
	st, err := f.Stat()
	if err != nil {
		return 0
	}
	return st.Size()
}

func safeOutputComponent(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r == '/' || r == '\\' || r == ':' || r < 0x20 {
			b.WriteByte('_')
		} else {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" || out == "." || out == ".." {
		return "package"
	}
	return out
}

func validAppID(appID string) bool {
	if len(appID) != 18 || !strings.HasPrefix(appID, "wx") {
		return false
	}
	for _, c := range appID[2:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
