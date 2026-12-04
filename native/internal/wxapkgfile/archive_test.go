package wxapkgfile

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fixtureMember struct {
	name string
	data []byte
}

func makeClearFixture(members ...fixtureMember) []byte {
	indexLen := uint32(4)
	bodyLen := uint32(0)
	for _, member := range members {
		indexLen += 4 + uint32(len(member.name)) + 8
		bodyLen += uint32(len(member.data))
	}
	bodyStart := uint32(fixedHeaderBytes) + indexLen
	out := make([]byte, int(fixedHeaderBytes)+int(indexLen)+int(bodyLen))
	out[0] = 0xBE
	binary.BigEndian.PutUint32(out[1:5], 1)
	binary.BigEndian.PutUint32(out[5:9], indexLen)
	binary.BigEndian.PutUint32(out[9:13], bodyLen)
	out[13] = 0xED
	binary.BigEndian.PutUint32(out[14:18], uint32(len(members)))
	indexPos := 18
	bodyPos := int(bodyStart)
	for _, member := range members {
		binary.BigEndian.PutUint32(out[indexPos:indexPos+4], uint32(len(member.name)))
		indexPos += 4
		copy(out[indexPos:], member.name)
		indexPos += len(member.name)
		binary.BigEndian.PutUint32(out[indexPos:indexPos+4], uint32(bodyPos))
		binary.BigEndian.PutUint32(out[indexPos+4:indexPos+8], uint32(len(member.data)))
		indexPos += 8
		copy(out[bodyPos:], member.data)
		bodyPos += len(member.data)
	}
	return out
}

func encryptFixture(t *testing.T, clear []byte, appID string) []byte {
	t.Helper()
	if len(clear) < 1023 {
		t.Fatal("fixture must have at least 1023 header/index bytes")
	}
	key, err := pbkdf2.Key(sha1.New, appID, []byte("saltiest"), 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, v1BlockBytes)
	copy(plain, clear[:1023])
	ciphertext := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, []byte("the iv: 16 bytes")).CryptBlocks(ciphertext, plain)
	out := append([]byte(v1Header), ciphertext...)
	xorKey := appID[len(appID)-2]
	for _, value := range clear[1023:] {
		out = append(out, value^xorKey)
	}
	return out
}

func writeInput(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestInspectAndExtractClearWxapkgFixture(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "clear.wxapkg")
	appJS := []byte("App({ onLaunch() {} });\n")
	cfg := []byte(`{"pages":["pages/home/index"]}`)
	fixture := makeClearFixture(
		fixtureMember{name: "/app-service.js", data: appJS},
		fixtureMember{name: "project.config.json", data: cfg},
		fixtureMember{name: "pages/home/index.js", data: []byte("Page({});")},
	)
	writeInput(t, input, fixture)
	inspection, err := InspectPath(input, "")
	if err != nil || len(inspection.Packages) != 1 {
		t.Fatalf("inspect: %+v %v", inspection, err)
	}
	info := inspection.Packages[0]
	if info.Error != "" || info.Encrypted || info.EntryCount != 3 || info.ExtractedBytes != uint64(len(appJS)+len(cfg)+len("Page({});")) {
		t.Fatalf("package summary: %+v", info)
	}
	out := filepath.Join(root, "restored")
	result, err := ExtractPath(input, out, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Files != 3 || result.Restore != "未执行源码反编译或恢复工程结构" || result.Decrypt == "" {
		t.Fatalf("extraction status: %+v", result)
	}
	for rel, want := range map[string][]byte{
		"app-service.js":      appJS,
		"project.config.json": cfg,
		"pages/home/index.js": []byte("Page({});"),
	} {
		got, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("extracted %s: %q %v", rel, got, err)
		}
	}
}

func TestV1MMWXRequiresAppIDAndSupportsExplicitDecryptAndExtract(t *testing.T) {
	root := t.TempDir()
	appID := "wx0123456789abcdef"
	plain := makeClearFixture(
		fixtureMember{name: "app.js", data: []byte("fixture source bytes")},
		fixtureMember{name: "static/large.bin", data: bytes.Repeat([]byte{0x5a}, 2048)},
	)
	encrypted := encryptFixture(t, plain, appID)
	input := filepath.Join(root, "encrypted.wxapkg")
	writeInput(t, input, encrypted)
	if _, err := Open(input, ""); err == nil || !strings.Contains(err.Error(), "请提供") {
		t.Fatalf("missing appid should be explicit: %v", err)
	}
	archive, err := Open(input, appID)
	if err != nil {
		t.Fatal(err)
	}
	info := archive.Info()
	if !info.Encrypted || !info.DecryptedInTemp || !info.AppIDRequired || !info.AppIDProvided || info.EntryCount != 2 {
		t.Fatalf("encrypted package state: %+v", info)
	}
	tempPath := archive.tempPath
	if _, err := os.Stat(tempPath); err != nil {
		t.Fatalf("private decrypted temp should exist during parse: %v", err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tempPath); !os.IsNotExist(err) {
		t.Fatalf("private decrypted temp was not removed: %v", err)
	}

	decryptedPath := filepath.Join(root, "clear-output.wxapkg")
	decryptedInfo, err := DecryptToFile(input, appID, decryptedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !decryptedInfo.Encrypted || decryptedInfo.DecryptedBytes != int64(len(plain)) {
		t.Fatalf("decrypt result: %+v", decryptedInfo)
	}
	got, err := os.ReadFile(decryptedPath)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypted bytes mismatch: %v", err)
	}
	if _, err := DecryptToFile(input, appID, decryptedPath); err == nil {
		t.Fatal("decrypt must not overwrite an existing file")
	}
	out := filepath.Join(root, "encrypted-extracted")
	result, err := ExtractPath(input, out, appID)
	if err != nil || !result.Packages[0].Encrypted || !result.Packages[0].Decrypted {
		t.Fatalf("encrypted extraction: %+v %v", result, err)
	}
	if got, err := os.ReadFile(filepath.Join(out, "app.js")); err != nil || string(got) != "fixture source bytes" {
		t.Fatalf("encrypted body extraction: %q %v", got, err)
	}
}

func TestParserRejectsTruncatedAndInvalidBoundaries(t *testing.T) {
	root := t.TempDir()
	valid := makeClearFixture(fixtureMember{name: "a.js", data: []byte("x")})
	cases := map[string][]byte{}
	cases["truncated"] = append([]byte(nil), valid[:len(valid)-1]...)
	badIndex := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badIndex[5:9], ^uint32(0))
	cases["index-length-overflow"] = badIndex
	badBody := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badBody[9:13], ^uint32(0))
	cases["body-length-overflow"] = badBody
	badCount := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badCount[14:18], ^uint32(0))
	cases["entry-count-overflow"] = badCount
	badOffset := append([]byte(nil), valid...)
	nameLen := binary.BigEndian.Uint32(badOffset[18:22])
	offsetAt := 22 + int(nameLen)
	binary.BigEndian.PutUint32(badOffset[offsetAt:offsetAt+4], uint32(len(badOffset)+1))
	cases["member-outside-body"] = badOffset
	badMarker := append([]byte(nil), valid...)
	badMarker[13] = 0
	cases["bad-marker"] = badMarker
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(root, name+".wxapkg")
			writeInput(t, p, data)
			if _, err := Open(p, ""); err == nil {
				t.Fatal("malformed package accepted")
			}
		})
	}
}

func TestMemberPathTraversalAndPlatformAmbiguityRejected(t *testing.T) {
	for _, name := range []string{"../outside.txt", "/../../outside.txt", `dir\..\outside.txt`, "C:/outside.txt", "a\x00b", ""} {
		if _, err := CleanMemberName(name); err == nil {
			t.Errorf("unsafe member path accepted: %q", name)
		}
	}
	if got, err := CleanMemberName("/pages/home/index.js"); err != nil || got != "pages/home/index.js" {
		t.Fatalf("leading slash normalization: %q %v", got, err)
	}
}

func TestTraversalPackageNeverWritesOutsideAndExistingOutputIsPreserved(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside.txt")
	input := filepath.Join(root, "traversal.wxapkg")
	writeInput(t, input, makeClearFixture(fixtureMember{name: "../outside.txt", data: []byte("evil")}))
	out := filepath.Join(root, "new-output")
	if _, err := ExtractPath(input, out, ""); err == nil {
		t.Fatal("traversal archive extracted")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("failed extraction left output directory: %v", err)
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatalf("archive wrote outside target: %v", err)
	}

	safeInput := filepath.Join(root, "safe.wxapkg")
	writeInput(t, safeInput, makeClearFixture(fixtureMember{name: "safe.txt", data: []byte("ok")}))
	writeInput(t, out+string(filepath.Separator)+"keep.txt", []byte("keep"))
	if _, err := ExtractPath(safeInput, out, ""); err == nil {
		t.Fatal("existing output was overwritten")
	}
	if got, err := os.ReadFile(filepath.Join(out, "keep.txt")); err != nil || string(got) != "keep" {
		t.Fatalf("existing output changed: %q %v", got, err)
	}
}

func TestDirectoryInputIsExplicitDirectAndBatchOutputIsSeparated(t *testing.T) {
	root := t.TempDir()
	inputDir := filepath.Join(root, "packages")
	writeInput(t, filepath.Join(inputDir, "one.wxapkg"), makeClearFixture(fixtureMember{name: "same.js", data: []byte("one")}))
	writeInput(t, filepath.Join(inputDir, "two.wxapkg"), makeClearFixture(fixtureMember{name: "same.js", data: []byte("two")}))
	writeInput(t, filepath.Join(inputDir, "note.txt"), []byte("ignored"))
	writeInput(t, filepath.Join(inputDir, "nested", "hidden.wxapkg"), makeClearFixture(fixtureMember{name: "hidden.js", data: []byte("hidden")}))
	inspection, err := InspectPath(inputDir, "")
	if err != nil || !inspection.IsDir || len(inspection.Packages) != 2 {
		t.Fatalf("direct directory scan: %+v %v", inspection, err)
	}
	out := filepath.Join(root, "batch-out")
	result, err := ExtractPath(inputDir, out, "")
	if err != nil || len(result.Packages) != 2 || result.Files != 2 {
		t.Fatalf("directory extraction: %+v %v", result, err)
	}
	one, err := os.ReadFile(filepath.Join(result.Packages[0].OutputDir, "same.js"))
	if err != nil || string(one) != "one" {
		t.Fatalf("first package output: %q %v", one, err)
	}
	two, err := os.ReadFile(filepath.Join(result.Packages[1].OutputDir, "same.js"))
	if err != nil || string(two) != "two" {
		t.Fatalf("second package output: %q %v", two, err)
	}
}

func TestDirectoryInputSymlinkIsReportedAndNeverFollowed(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.wxapkg")
	writeInput(t, outside, makeClearFixture(fixtureMember{name: "secret.txt", data: []byte("not read through symlink")}))
	inputDir := filepath.Join(root, "selected")
	if err := os.Mkdir(inputDir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(inputDir, "linked.wxapkg")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	inspection, err := InspectPath(inputDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(inspection.Packages) != 1 || !strings.Contains(inspection.Packages[0].Error, "符号链接") {
		t.Fatalf("symlink should be reported but not followed: %+v", inspection)
	}
	if _, err := ExtractPath(inputDir, filepath.Join(root, "out"), ""); err == nil {
		t.Fatal("directory extraction should reject a symlink member")
	}
	if _, err := os.Stat(filepath.Join(root, "out")); !os.IsNotExist(err) {
		t.Fatalf("rejected symlink batch created output: %v", err)
	}
}

func TestCanceledContextStopsBeforeReadingInput(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := InspectPathContext(ctx, "/does/not/read", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected immediate cancellation, got %v", err)
	}
}

func TestInputSymlinkIsRejected(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real.wxapkg")
	writeInput(t, real, makeClearFixture(fixtureMember{name: "a.js", data: []byte("x")}))
	link := filepath.Join(root, "link.wxapkg")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Open(link, ""); err == nil {
		t.Fatal("input symlink accepted")
	}
}
