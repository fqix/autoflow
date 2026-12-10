package keep

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnit(t *testing.T) {
	u, err := Unit(LaunchdSpec{Executable: "/opt/bin/autoflow", Config: "/home/a b/.config/autoflow",
		State: "/home/a/.local/state/autoflow/keep.json", PathEnv: "/usr/bin:/bin:/x%y:/opt/$t"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ExecStart="/opt/bin/autoflow" "keep" "-c" "/home/a b/.config/autoflow" "--state" "/home/a/.local/state/autoflow/keep.json"`,
		`Environment="PATH=/usr/bin:/bin:/x%%y:/opt/$$t"`, // % (specifiers) and $ (variables) are doubled
		"Restart=on-failure", "RestartSec=60", "WantedBy=default.target",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
	if _, err := Unit(LaunchdSpec{Executable: "autoflow", Config: "/c", State: "/s"}); err == nil {
		t.Fatal("a relative path should be rejected")
	}
}

func TestDefaultUnitPathAndInstallFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", "")
	if p := DefaultUnitPath(home); p != filepath.Join(home, ".config", "systemd", "user", UnitName) {
		t.Fatalf("default path: %s", p)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	p := DefaultUnitPath(home)
	if p != filepath.Join(home, "xdg", "systemd", "user", UnitName) {
		t.Fatalf("XDG path: %s", p)
	}
	if changed, err := InstallFile(p, "a", false); err != nil || !changed {
		t.Fatalf("first install: %v %v", changed, err)
	}
	if changed, err := InstallFile(p, "a", false); err != nil || changed {
		t.Fatalf("same content: %v %v", changed, err)
	}
	if _, err := InstallFile(p, "b", false); err == nil {
		t.Fatal("different content without force should fail")
	}
	if changed, err := InstallFile(p, "b", true); err != nil || !changed {
		t.Fatalf("force: %v %v", changed, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "b" {
		t.Fatalf("content: %q", b)
	}
}
