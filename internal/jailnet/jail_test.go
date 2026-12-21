package jailnet

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/langsjo/t3jail/internal/netrules"
)

func TestReadListMergesEphemeralEntries(t *testing.T) {
	dir := t.TempDir()
	j := &Jail{listPath: filepath.Join(dir, "network.list"), ephemeralPath: filepath.Join(dir, "ephemeral.list")}
	os.WriteFile(j.listPath, []byte("# comment\ngithub.com\n"), 0o600)

	entries := func() []string {
		t.Helper()
		l, err := j.readList()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range l.Entries() {
			out = append(out, e.String())
		}
		return out
	}
	// A missing ephemeral list is normal: nothing was allowed this run.
	if got := entries(); !slices.Equal(got, []string{"github.com"}) {
		t.Errorf("got %v", got)
	}
	os.WriteFile(j.ephemeralPath, []byte("example.com:22\ngithub.com\n"), 0o600)
	if got := entries(); !slices.Equal(got, []string{"github.com", "example.com:22"}) {
		t.Errorf("got %v", got)
	}
	os.WriteFile(j.ephemeralPath, []byte("bad name\n"), 0o600)
	if _, err := j.readList(); err == nil {
		t.Error("broken ephemeral list accepted")
	}
}

func TestReloadKeepsConnectionsThatWinOverABlock(t *testing.T) {
	addr := netip.MustParseAddr("130.1.0.2")
	blocks := []netrules.PrefixBlock{{Prefix: netip.MustParsePrefix("130.1.0.0/16"), Level: 1}}
	https := func(level int) []netrules.Destination {
		return []netrules.Destination{{Prefix: netip.PrefixFrom(addr, 32), Ports: netrules.PortRange{Proto: netrules.TCP, First: 443, Last: 443}, Level: level}}
	}
	for _, tc := range []struct {
		name    string
		allowed []netrules.Destination
		port    uint16
		cut     bool
	}{
		{"not allowed", nil, 443, true},
		{"plain allow", https(0), 443, true},
		{"+ allow", https(1), 443, false},
		{"+ allow, other port", https(1), 22, true},
	} {
		if got := blockWins(blocks, tc.allowed, addr, netrules.TCP, tc.port); got != tc.cut {
			t.Errorf("%s: cut = %v, want %v", tc.name, got, tc.cut)
		}
	}
}
