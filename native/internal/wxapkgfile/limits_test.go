package wxapkgfile

import (
	"fmt"
	"path/filepath"
	"testing"
)

func TestLargeEntryIndexIsPagedInResponse(t *testing.T) {
	members := make([]fixtureMember, 600)
	for i := range members {
		members[i] = fixtureMember{name: fmt.Sprintf("assets/%04d.dat", i), data: []byte{byte(i)}}
	}
	input := filepath.Join(t.TempDir(), "many.wxapkg")
	writeInput(t, input, makeClearFixture(members...))
	archive, err := Open(input, "")
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	info := archive.Info()
	if info.EntryCount != 600 || len(info.Entries) != maxVisibleEntries || !info.EntriesTruncated {
		t.Fatalf("unbounded entry response: count=%d preview=%d truncated=%v", info.EntryCount, len(info.Entries), info.EntriesTruncated)
	}
}
