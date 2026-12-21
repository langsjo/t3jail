package netrules

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// List is a parsed network.list: entries that allow destinations and blocks
// that refuse them. Comments and blank lines are kept so the CLI can edit the
// file without destroying what the user wrote.
type List struct {
	lines []line
}

type line struct {
	raw   string
	entry *Entry // nil for comments and blank lines
}

// DefaultList is written when an instance is created.
const DefaultList = `# Network allowlist for the t3jail VM. One entry per line; see
# ` + "`t3jail net --help`" + ` for the syntax. Edit with ` + "`t3jail net allow/block/remove`" + `
# or by hand (then run ` + "`t3jail net reload`" + `). Lines starting with ! are
# blocks, which win over entries that allow the same destination; + allows
# despite a !, !! blocks despite a +, and so on.

# Needed to rebuild NixOS inside the VM.
cache.nixos.org
channels.nixos.org
releases.nixos.org
tarballs.nixos.org
*.github.com
*.githubusercontent.com
`

// ParseList parses a whole file; errors name the offending line.
func ParseList(data []byte) (*List, error) {
	l := &List{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		raw := sc.Text()
		content, _, _ := strings.Cut(raw, "#")
		content = strings.TrimSpace(content)
		if content == "" {
			l.lines = append(l.lines, line{raw: raw})
			continue
		}
		e, err := Parse(content)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		l.lines = append(l.lines, line{raw: raw, entry: &e})
	}
	return l, sc.Err()
}

// Entries returns all entries in file order.
func (l *List) Entries() []Entry {
	var out []Entry
	for _, ln := range l.lines {
		if ln.entry != nil {
			out = append(out, *ln.entry)
		}
	}
	return out
}

// Add appends e unless an identical entry exists; it reports whether it did.
func (l *List) Add(e Entry) bool {
	if l.index(e) >= 0 {
		return false
	}
	l.lines = append(l.lines, line{raw: e.String(), entry: &e})
	return true
}

// Remove deletes the identical entry; it reports whether one existed.
func (l *List) Remove(e Entry) bool {
	i := l.index(e)
	if i < 0 {
		return false
	}
	l.lines = append(l.lines[:i], l.lines[i+1:]...)
	return true
}

// RemoveSuperseded deletes the entries that have no effect next to e and
// returns them.
func (l *List) RemoveSuperseded(e Entry) []Entry {
	var removed []Entry
	for _, old := range l.Entries() {
		if e.Supersedes(old) && l.Remove(old) {
			removed = append(removed, old)
		}
	}
	return removed
}

// Contains reports whether an identical entry exists.
func (l *List) Contains(e Entry) bool { return l.index(e) >= 0 }

func (l *List) index(e Entry) int {
	want := e.String()
	for i, ln := range l.lines {
		if ln.entry != nil && ln.entry.String() == want {
			return i
		}
	}
	return -1
}

func (l *List) Bytes() []byte {
	var b bytes.Buffer
	for _, ln := range l.lines {
		b.WriteString(ln.raw)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// LevelPorts holds the ports allowed at each level.
type LevelPorts [MaxLevel + 1][]PortRange

// Empty reports whether no level allows any port.
func (p LevelPorts) Empty() bool { return p.Equal(LevelPorts{}) }

func (p LevelPorts) Equal(o LevelPorts) bool {
	return slices.EqualFunc(p[:], o[:], slices.Equal[[]PortRange])
}

// Merge returns the ports p or o allow, merged per level.
func (p LevelPorts) Merge(o LevelPorts) LevelPorts {
	for level := range p {
		p[level] = MergePorts(slices.Concat(p[level], o[level]))
	}
	return p
}

// PortsForName returns the merged ports of the allowing entries that match
// name and have at least minLevel. Pass the BlockLevel to leave out the
// entries that a block wins over.
func (l *List) PortsForName(name string, minLevel int) LevelPorts {
	var ports LevelPorts
	for _, e := range l.Entries() {
		if !e.Block && e.Level >= minLevel && e.MatchesName(name) {
			ports[e.Level] = append(ports[e.Level], e.EffectivePorts()...)
		}
	}
	return ports.Merge(LevelPorts{})
}

// PrefixRule is an explicit address allow with its ports.
type PrefixRule struct {
	Prefix netip.Prefix
	Ports  []PortRange
	Level  int
}

// PrefixBlock is an address block, on every port and protocol.
type PrefixBlock struct {
	Prefix netip.Prefix
	Level  int
}

// String returns the entry the block came from.
func (b PrefixBlock) String() string {
	return Entry{Block: true, Level: b.Level, Kind: KindPrefix, Prefix: b.Prefix}.String()
}

// Prefixes returns the explicit address entries that allow.
func (l *List) Prefixes() []PrefixRule {
	var out []PrefixRule
	for _, e := range l.Entries() {
		if !e.Block && e.Kind == KindPrefix {
			out = append(out, PrefixRule{Prefix: e.Prefix, Ports: e.EffectivePorts(), Level: e.Level})
		}
	}
	return out
}

// BlockLevel returns the level an allow of chain[0] needs to win over the
// blocks that apply to it, 0 if none do. The rest of chain are the names its
// lookup went through as CNAMEs: a block of one of those applies too, unless
// an allow of that same name wins over it.
func (l *List) BlockLevel(chain ...string) int {
	level := 0
	for i, name := range chain {
		block, allow := 0, 0
		for _, e := range l.Entries() {
			if !e.MatchesName(name) {
				continue
			}
			if e.Block {
				block = max(block, e.Level)
			} else {
				allow = max(allow, e.Level)
			}
		}
		if i == 0 || block > allow {
			level = max(level, block)
		}
	}
	return level
}

// BlockedPrefixes returns the address blocks.
func (l *List) BlockedPrefixes() []PrefixBlock {
	var out []PrefixBlock
	for _, e := range l.Entries() {
		if e.Block && e.Kind == KindPrefix {
			out = append(out, PrefixBlock{Prefix: e.Prefix, Level: e.Level})
		}
	}
	return out
}

// Destination is one address range and port range (of one protocol) allowed at
// a level, the unit the firewall sets are built from.
type Destination struct {
	Prefix netip.Prefix
	Ports  PortRange
	Level  int
}

// Destinations expands the rule into one destination per port range.
func (r PrefixRule) Destinations() []Destination {
	dests := make([]Destination, 0, len(r.Ports))
	for _, ports := range r.Ports {
		dests = append(dests, Destination{Prefix: r.Prefix, Ports: ports, Level: r.Level})
	}
	return dests
}
