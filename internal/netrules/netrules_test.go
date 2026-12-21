package netrules

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseCanonical(t *testing.T) {
	cases := map[string]string{
		"GitHub.com.":            "github.com",
		"*.github.com":           "*.github.com",
		"github.com:22":          "github.com:22",
		"host.example:443,80":    "host.example:80,443",
		"h:8000-8100,8050,8101":  "h:8000-8101",
		"h:53/UDP,443,443/udp":   "h:443,53/udp,443/udp",
		"h:80/tcp":               "h:80",
		"h:1-10/udp,11-20/udp,5": "h:5,1-20/udp",
		"[2001:db8::1]:53/udp":   "[2001:db8::1]:53/udp",
		"203.0.113.7":            "203.0.113.7",
		"203.0.113.0/24:22":      "203.0.113.0/24:22",
		"2001:db8::1":            "2001:db8::1",
		"2001:db8::/32":          "2001:db8::/32",
		"[2001:db8::/32]:443":    "[2001:db8::/32]:443",
		"[2001:db8::1]":          "2001:db8::1",
		"_srv.example.com":       "_srv.example.com",
		"  spaced.example.com  ": "spaced.example.com",
		"!Ads.Example.":          "!ads.example",
		"!*.ads.example":         "!*.ads.example",
		"!198.51.100.0/24":       "!198.51.100.0/24",
		"![2001:db8::/32]":       "!2001:db8::/32",
		"!!ads.example":          "!!ads.example",
		"+*.example.com:22":      "+*.example.com:22",
		"+++[2001:db8::1]:443":   "+++[2001:db8::1]:443",
	}
	for in, want := range cases {
		e, err := Parse(in)
		if err != nil {
			t.Errorf("Parse(%q): %v", in, err)
			continue
		}
		if got := e.String(); got != want {
			t.Errorf("Parse(%q).String() = %q, want %q", in, got, want)
		}
		if again, err := Parse(e.String()); err != nil || again.String() != want {
			t.Errorf("canonical form %q does not round-trip: %v", want, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, bad := range []string{
		"", "*", "*.", "a..b", "-a.com", "a-.com", "ex ample.com", "foo*.com", "a.*.com",
		"github.com:", "github.com:0", "github.com:70000", "github.com:443-80", "github.com:x",
		"github.com:53/icmp", "github.com:/udp", "github.com:53/",
		"!", "+", "!+a.com", "+!a.com", "!!!!a.com", "++++a.com", "!!a.com:443", "+ a.com", "!a.com:443", "![2001:db8::1]:53/udp", "! a.com",
		"203.0.113.7/24",   // host bits set
		"[2001:db8::1:443", // missing ]
		"[2001:db8::1]443", // missing :
		"fe80::1%eth0",     // zone
		strings.Repeat("a", 64) + ".com",
	} {
		if e, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) = %v, want error", bad, e)
		}
	}
}

func TestMatchesName(t *testing.T) {
	exact, _ := Parse("github.com")
	wild, _ := Parse("*.github.com")
	cases := []struct {
		e     Entry
		name  string
		match bool
	}{
		{exact, "github.com", true},
		{exact, "GITHUB.COM.", true},
		{exact, "api.github.com", false},
		{exact, "notgithub.com", false},
		{wild, "github.com", true},
		{wild, "api.github.com", true},
		{wild, "a.b.github.com", true},
		{wild, "notgithub.com", false},
		{wild, "github.com.evil.example", false},
	}
	for _, c := range cases {
		if got := c.e.MatchesName(c.name); got != c.match {
			t.Errorf("%v matches %q = %v, want %v", c.e, c.name, got, c.match)
		}
	}
}

func TestPortsForNameUnionsMatchingEntries(t *testing.T) {
	l, err := ParseList([]byte("github.com\n*.github.com:22\nother.example:8080\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ports := l.PortsForName("github.com", 0); !ports.Equal(LevelPorts{{{TCP, 22, 22}, {TCP, 80, 80}, {TCP, 443, 443}}}) {
		t.Errorf("github.com ports = %v", ports)
	}
	if ports := l.PortsForName("api.github.com", 0); !ports.Equal(LevelPorts{{{TCP, 22, 22}}}) {
		t.Errorf("api.github.com ports = %v (exact ports only)", ports)
	}
	if !l.PortsForName("example.com", 0).Empty() {
		t.Error("unlisted name matched")
	}
}

func TestLongerMarkersWin(t *testing.T) {
	https := []PortRange{{TCP, 443, 443}}
	for _, tc := range []struct {
		list string
		want LevelPorts
	}{
		{"x.example:443\n!*.example\n", LevelPorts{}},
		{"+x.example:443\n!*.example\n", LevelPorts{1: https}},
		{"+x.example:443\n!!*.example\n", LevelPorts{}},
		{"++x.example:443\n!!*.example\n", LevelPorts{2: https}},
		{"++x.example:443\n!!!*.example\n", LevelPorts{}},
		{"+++x.example:443\n!!!*.example\n", LevelPorts{3: https}},
		// Only the entry that wins opens its ports.
		{"x.example\n+x.example:443\n!x.example\n", LevelPorts{1: https}},
		{"x.example:22\n+x.example:443\n", LevelPorts{0: {{TCP, 22, 22}}, 1: https}},
	} {
		l, err := ParseList([]byte(tc.list))
		if err != nil {
			t.Fatal(err)
		}
		if got := l.PortsForName("x.example", l.BlockLevel("x.example")); !got.Equal(tc.want) {
			t.Errorf("%q: ports %v, want %v", tc.list, got, tc.want)
		}
	}
}

func TestBlockLevelFollowsCNAMEs(t *testing.T) {
	l, err := ParseList([]byte("+x.example\n!x.example\n!!*.cdn.example\n!edge.example\n+edge.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		chain []string
		want  int
	}{
		{[]string{"x.example"}, 1},
		{[]string{"x.example", "a.cdn.example"}, 2},
		{[]string{"free.example", "a.cdn.example"}, 2},
		// The target's own + wins over its block.
		{[]string{"free.example", "edge.example"}, 0},
	} {
		if got := l.BlockLevel(tc.chain...); got != tc.want {
			t.Errorf("BlockLevel(%v) = %d, want %d", tc.chain, got, tc.want)
		}
	}
}

func TestBlocksAreSeparateFromAllows(t *testing.T) {
	l, err := ParseList([]byte("*.example.com\n!ads.example.com\n!*.track.example.com\n10.0.0.0/8:22\n!10.1.0.0/16\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{
		"ads.example.com":       1,
		"x.ads.example.com":     0,
		"track.example.com":     1,
		"a.b.track.example.com": 1,
		"www.example.com":       0,
	} {
		if got := l.BlockLevel(name); got != want {
			t.Errorf("BlockLevel(%q) = %v, want %v", name, got, want)
		}
	}
	if got := l.BlockedPrefixes(); !slices.Equal(got, []PrefixBlock{{netip.MustParsePrefix("10.1.0.0/16"), 1}}) {
		t.Errorf("BlockedPrefixes = %v", got)
	}
	if got := l.Prefixes(); len(got) != 1 || got[0].Prefix != netip.MustParsePrefix("10.0.0.0/8") {
		t.Errorf("Prefixes = %v", got)
	}
	allow, block := mustParse(t, "ads.example.com"), mustParse(t, "!ads.example.com")
	if l.Contains(allow) || !l.Contains(block) {
		t.Error("an allow and a block of the same name must be different entries")
	}
}

func TestListEditingPreservesComments(t *testing.T) {
	src := "# header\n\ngithub.com # needed for git\n*.example.com\n"
	l, err := ParseList([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	e, _ := Parse("NEW.example.org")
	if !l.Add(e) || l.Add(e) {
		t.Fatal("Add should succeed once")
	}
	dup, _ := Parse("GitHub.com.")
	if l.Add(dup) {
		t.Fatal("equivalent entry added twice")
	}
	rm, _ := Parse("*.example.com")
	if !l.Remove(rm) || l.Remove(rm) {
		t.Fatal("Remove should succeed once")
	}
	want := "# header\n\ngithub.com # needed for git\nnew.example.org\n"
	if got := string(l.Bytes()); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestParseListReportsLine(t *testing.T) {
	_, err := ParseList([]byte("ok.example\n\nbad name\n"))
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("err = %v", err)
	}
}

func TestDefaultListParses(t *testing.T) {
	l, err := ParseList([]byte(DefaultList))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cache.nixos.org", "github.com", "api.github.com", "codeload.github.com", "objects.githubusercontent.com"} {
		if l.PortsForName(name, 0).Empty() {
			t.Errorf("default list does not allow %s", name)
		}
	}
}

func TestPrefixes(t *testing.T) {
	l, _ := ParseList([]byte("192.168.1.50:22\n[2001:db8::/32]\nexample.com\n"))
	got := l.Prefixes()
	want := []PrefixRule{
		{netip.MustParsePrefix("192.168.1.50/32"), []PortRange{{TCP, 22, 22}}, 0},
		{netip.MustParsePrefix("2001:db8::/32"), DefaultPorts, 0},
	}
	if len(got) != 2 || got[0].Prefix != want[0].Prefix || !slices.Equal(got[0].Ports, want[0].Ports) || got[1].Prefix != want[1].Prefix || !slices.Equal(got[1].Ports, want[1].Ports) {
		t.Fatalf("got %+v", got)
	}
}

func TestCovers(t *testing.T) {
	for _, tc := range []struct {
		allow, req string
		want       bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "example.com:443", true},
		{"example.com:443", "example.com", false},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "*.api.example.com", true},
		{"api.example.com", "*.api.example.com", false},
		{"example.com:1-1000", "example.com:22,80", true},
		{"example.com:1-1000", "example.com:53/udp", false},
		{"example.com:443,443/udp", "example.com:443/udp", true},
		{"other.com", "example.com", false},
		{"192.0.2.1", "example.com", false},
		{"!example.com", "example.com", false},
		{"*.example.com", "!api.example.com", false},
	} {
		a, b := mustParse(t, tc.allow), mustParse(t, tc.req)
		if got := a.Covers(b); got != tc.want {
			t.Errorf("%s covers %s = %v, want %v", tc.allow, tc.req, got, tc.want)
		}
	}
}

func TestSupersedes(t *testing.T) {
	for _, tc := range []struct {
		entry, old string
		want       bool
	}{
		{"+example.com", "example.com", true},
		{"+example.com", "example.com:443", true},
		{"+example.com:443", "example.com", false}, // would lose port 80
		{"++example.com", "+example.com", true},
		{"example.com", "+example.com", false},
		{"example.com", "example.com", false},
		{"+*.example.com", "example.com", false},
		{"+example.com", "!example.com", false},
		{"!!example.com", "!example.com", true},
		{"!!example.com", "+example.com", false},
		{"+198.51.100.7:443", "198.51.100.7:443", true},
		{"+198.51.100.0/24", "198.51.100.7", false},
	} {
		if got := mustParse(t, tc.entry).Supersedes(mustParse(t, tc.old)); got != tc.want {
			t.Errorf("%s supersedes %s = %v, want %v", tc.entry, tc.old, got, tc.want)
		}
	}
}

func mustParse(t *testing.T, s string) Entry {
	t.Helper()
	e, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
