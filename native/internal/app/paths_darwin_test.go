//go:build darwin

package app

import (
	"path/filepath"
	"testing"
)

func TestResolveUsesUserApplicationSupportForMacBundle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("WMPF_HOME", "")
	t.Setenv("WMPF_DATA_ROOT", "")
	t.Setenv("WMPF_RUNTIME_DIR", "")
	p, err := Resolve("")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, "Library", "Application Support", "WMPFWorkbench")
	if p.Data != want {
		t.Fatalf("data path=%q want=%q", p.Data, want)
	}
	if p.Out != filepath.Join(want, "out") {
		t.Fatalf("out path must stay outside the app bundle: %q", p.Out)
	}
}
