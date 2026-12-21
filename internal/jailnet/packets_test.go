package jailnet

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/langsjo/t3jail/internal/guestabi"
	"github.com/langsjo/t3jail/internal/netrules"
)

// packetPeer makes the test binary act as one end of a connection inside a
// namespace: "listen ADDR..." or "dial ADDR...", which prints what connected.
const packetPeer = "T3JAIL_TEST_PACKET_PEER"

func TestPacketPeer(t *testing.T) {
	verb, addrs, _ := strings.Cut(os.Getenv(packetPeer), " ")
	switch verb {
	case "listen":
		for _, addr := range strings.Fields(addrs) {
			if _, err := net.Listen("tcp", addr); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Minute)
	case "dial":
		for _, addr := range strings.Fields(addrs) {
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err == nil {
				c.Close()
			}
			fmt.Printf("dial %s %v\n", addr, err == nil)
		}
	default:
		t.Skip("helper for TestRulesetPrecedence")
	}
}

// TestRulesetPrecedence sends connections from a guest namespace through the
// real ruleset to a server namespace.
func TestRulesetPrecedence(t *testing.T) {
	// The script mounts over /run, where NixOS keeps its PATH, so it gets the
	// directories the tools really are in.
	var path []string
	for _, tool := range []string{"nft", "ip", "mount", "sleep"} {
		file, err := exec.LookPath(tool)
		if err != nil {
			t.Skip(tool + " not installed")
		}
		if file, err = filepath.EvalSymlinks(file); err != nil {
			t.Fatal(err)
		}
		path = append(path, filepath.Dir(file))
	}
	if exec.Command("unshare", "-rn", "true").Run() != nil {
		t.Skip("unprivileged user namespaces unavailable")
	}

	list, err := netrules.ParseList([]byte(`
!130.1.0.0/16
130.1.0.1
+130.1.0.2:443
!!130.1.2.0/24
+130.1.2.1
++130.1.2.2
130.9.0.1
+10.0.0.2
[2a00:1::1]
!2a00:1::/32
+[2a00:1::2]
`))
	if err != nil {
		t.Fatal(err)
	}
	// What the DNS filter granted: address, level.
	names := map[string]int{
		"130.1.0.3": 0, "130.1.0.4": 1, "130.1.2.3": 1, "130.1.2.4": 2,
		"130.9.0.2": 0, "10.0.0.3": 3, "81.2.69.3": 3, "2a00:1::3": 0, "2a00:1::4": 1,
	}
	want := map[string]bool{
		"130.1.0.1:443": false, // ! wins over a plain address
		"130.1.0.2:443": true,  // + wins over !
		"130.1.0.2:80":  false, // only on the ports of the + entry
		"130.1.2.1:443": false, // !! wins over +
		"130.1.2.2:443": true,  // ++ wins over !!
		"130.1.0.3:443": false, // the same for names
		"130.1.0.4:443": true,
		"130.1.2.3:443": false,
		"130.1.2.4:443": true,
		"130.9.0.1:443": true,
		"130.9.0.2:443": true,
		"130.9.0.3:443": false, // nothing allows it
		// Names never open private and host networks, addresses do.
		"10.0.0.2:443":  true,
		"10.0.0.3:443":  false,
		"81.2.69.3:443": false,

		"[2a00:1::1]:443": false,
		"[2a00:1::2]:443": true,
		"[2a00:1::3]:443": false,
		"[2a00:1::4]:443": true,
	}

	fw, scripts := recordingFirewall()
	if err := fw.Init(guestabi.Get()); err != nil {
		t.Fatal(err)
	}
	fw.SetHostNets([]netip.Prefix{netip.MustParsePrefix("81.2.69.0/24")})
	fw.SetBlocks(list.BlockedPrefixes())
	var allows, grants []netrules.Destination
	for _, r := range list.Prefixes() {
		allows = append(allows, r.Destinations()...)
	}
	fw.SetPrefixAllows(netrules.Normalize(allows))
	for addr, level := range names {
		a := netip.MustParseAddr(addr)
		grants = append(grants, netrules.Destination{Prefix: netip.PrefixFrom(a, a.BitLen()), Ports: netrules.PortRange{Proto: netrules.TCP, First: 443, Last: 443}, Level: level})
	}
	fw.UpdateDNSAllows(nil, grants)

	var addAddrs strings.Builder
	var dests []string
	for dest := range want {
		dests = append(dests, dest)
		a := netip.MustParseAddrPort(dest).Addr()
		fmt.Fprintf(&addAddrs, "ip -n server addr replace %s/%d dev lo\n", a, a.BitLen())
	}
	var nft strings.Builder
	for _, s := range *scripts {
		nft.WriteString("nft -f - <<'NFT'\n" + s + "\nNFT\n")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	peer := func(ns, job string) string {
		return fmt.Sprintf("%s='%s' ip netns exec %s '%s' -test.run '^TestPacketPeer$' -test.v", packetPeer, job, ns, self)
	}
	script := "PATH=" + strings.Join(path, ":") + `
mount -t tmpfs tmpfs /run
ip netns add guest
ip netns add server
ip link add ` + TapName + ` type veth peer name eth0 netns guest
ip link add out0 type veth peer name eth0 netns server
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
for ns in guest server; do ip -n $ns link set lo up; ip -n $ns link set eth0 up; done
ip link set ` + TapName + ` up
ip link set out0 up
ip addr add 172.31.1.1/24 dev ` + TapName + `
ip -n guest addr add 172.31.1.2/24 dev eth0
ip -n guest route add default via 172.31.1.1
ip addr add 172.31.2.1/24 dev out0
ip -n server addr add 172.31.2.2/24 dev eth0
ip route add default via 172.31.2.2
ip addr add fd00:1::1/64 dev ` + TapName + ` nodad
ip -n guest addr add fd00:1::2/64 dev eth0 nodad
ip -n guest route add default via fd00:1::1
ip addr add fd00:2::1/64 dev out0 nodad
ip -n server addr add fd00:2::2/64 dev eth0 nodad
ip route add default via fd00:2::2
` + addAddrs.String() + nft.String() + `
` + peer("server", "listen :443 :80") + ` >/dev/null 2>&1 &
trap "kill $!" EXIT
sleep 1
` + peer("guest", "dial "+strings.Join(dests, " "))
	out, err := exec.Command("unshare", "-rnm", "sh", "-euc", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for dest, reach := range want {
		if !strings.Contains(string(out), fmt.Sprintf("dial %s %v\n", dest, reach)) {
			t.Errorf("%s: want reachable = %v", dest, reach)
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}
