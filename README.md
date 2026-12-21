# t3jail

> [!WARNING]
> This is basically completely slop coded in its current state. I have read and reviewed the
> Nix/NixOS side but not the Go CLI, though I plan to do it at some point. If you see this warning,
> I have not done that yet.


Run the [T3 Code](https://github.com/pingdotgg/t3code) server, and with it
your coding agents, in a persistent NixOS VM on your machine. The agents get
a full NixOS system with sudo, but cannot read your files or reach your home
network: the VM only sees the directories you share, and all of its traffic
passes a domain allowlist on the host. The T3 desktop app runs on the host
and connects to the server in the VM.

Everything runs as your user; nothing needs root on the host.

## Requirements

- x86_64 Linux with KVM (`/dev/kvm` accessible to you), `/dev/net/tun` and
  unprivileged user namespaces. Tested on NixOS. aarch64 Linux should work but
  is untested; macOS is not supported.
- Nix with flakes enabled.

## Quick start

    nix run github:langsjo/t3jail -- start

The first start builds the VM's disk image (a few minutes) and creates a 64G
sparse disk, an SSH key and the default configuration. Then:

    t3jail ssh               # a shell in the VM, as user `agent` with sudo
    t3jail pair              # a link to connect a T3 Code client, see below
    t3jail stop

To install it, add `github:langsjo/t3jail` as a flake input and put
`inputs.t3jail.packages.${system}.default` in your packages.

## Using it

| Command | What it does |
|---|---|
| `start [-c/--cpu N] [-m/--mem 8G] [--max-cpu N] [--max-mem 16G]` | Boot the VM. |
| `stop [--force]`, `status [--json]` | Shut it down; show its state and size. |
| `ssh [-- cmd]`, `console` | Shell over SSH; serial console (Ctrl-] detaches). |
| `logs [-f] [--log serial\|dns\|daemon]` | Logs. |
| `net allow\|block\|remove\|unblock\|list\|log\|reload\|requests\|mode` | Network allowlist, see below. |
| `mount add\|remove\|list` | Share host directories, see below. |
| `port open\|close to\|from PORT[:PORT]...`, `port list` | Forward TCP ports into (`to`) or out of (`from`) the VM until closed or the VM stops; `open --persist` also opens them at every start. |
| `resize [-c/--cpu N] [-m/--mem SIZE]` | Change vCPUs and RAM while running. |
| `config pull\|push [--switch]` | Sync the VM's `/etc/nixos` with a host clone. |
| `git remote add [NAME] [-r/--repo REPO]` | Add a git remote for a repository in the VM, see below. |
| `pair` | Sign a T3 client in to the server in the VM. |
| `disk resize SIZE` | Grow the disk and root filesystem, also while running. |
| `start --rescue` | Boot the rescue system, see Recovery. |

Every command has `--help`.

### Files

- `~/.config/t3jail/default/config.toml`: default CPUs, memory, disk size, T3
  port, desktop app command.
- `~/.config/t3jail/default/network.list`: the allowlist.
- `~/.local/state/t3jail/default/`: the VM disk, SSH key, persisted mounts
  and port forwards, logs.
- `$XDG_RUNTIME_DIR/t3jail/default/`: sockets, readable only by you.

### Network allowlist

The VM reaches only destinations on the allowlist; everything else fails
immediately (DNS answers REFUSED, connections are reset). Initially allowed:
`cache.nixos.org`, `channels.nixos.org`, `releases.nixos.org`,
`tarballs.nixos.org`, `*.github.com`,
`*.githubusercontent.com`.

    t3jail net allow registry.npmjs.org      # until the VM stops
    t3jail net allow -p '*.pypi.org'         # permanently
    t3jail net allow -p github.com:22        # only port 22
    t3jail net allow time.example:123/udp    # UDP
    t3jail net remove registry.npmjs.org
    t3jail net log -f                        # DNS queries and decisions

Entries are `name` (exactly that name), `*.name` (the name and everything
below it), addresses and networks (`192.0.2.7`, `198.51.100.0/24`,
`[2001:db8::/32]`). Ports default to TCP 80 and 443; `:22`, `:80,443` or
`:8000-8100` replace them. Ports ending in `/udp` are UDP: `:53/udp`,
`:443,443/udp` (HTTP/3 too).

Blocks win over everything that allows the same destination:

    t3jail net block -p '*.ads.example'      # stored as !*.ads.example
    t3jail net block 198.51.100.0/24         # every port and protocol
    t3jail net unblock '*.ads.example'

To make an exception to a block, start the entry with `+`. A longer marker (up
to 3) wins over a shorter one, and `+` wins over `!` of the same length, so the
order is plain, `!`, `+`, `!!`, `++`, `!!!`, `+++`:

    t3jail net block 198.51.100.0/24
    t3jail net allow +files.example:443      # reachable despite the block
    t3jail net block '!!198.51.100.66'       # blocked despite any + entry

A `+` name wins over blocks of the name and of the addresses it resolves to.
Adding an entry removes the same one with a shorter marker, unless that one has
other ports, or is permanent and the new one is not.

A blocked name is refused by the VM's DNS, also when an allowed name is a
CNAME alias for it; a blocked address is refused by the firewall.

Names are enforced by address: when the VM resolves an allowed name, the
answer's addresses are opened for that entry's ports. Changes apply
immediately; removing an entry also cuts its open connections.

Private, loopback, link-local, CGNAT and other special-purpose ranges, and the
host's own addresses and local networks (followed live, so a VPN coming up is
covered), are blocked even if an allowed name resolves to them, also one with
`+`. An explicit address or network entry overrides that block.

Agents can ask for a blocked name instead of working around it:

    t3jail-request registry.npmjs.org '*.pypi.org' "install the dependencies"   # in the VM

This waits until you answer and exits 0 if all the names are allowed. You get a desktop
notification (if `notify-send` is installed), repeated every minute while
requests are unanswered (`[net] request_reminder_secs` in config.toml, 0 for
none); `t3jail net requests` lists the
pending requests and lets you mark each as kept blocked, allowed until the VM
stops, or allowed permanently. `t3jail net allow` also answers matching
requests. Only names can be requested, not addresses, so a request never
overrides the block of private and host networks, and wildcards that would
cover a public suffix (`*.com`, `*.github.io`) are refused. A request for a blocked
name is answered `blocked` at once.

The network mode says what is enforced, without editing the list:

    t3jail net mode                 # show it
    t3jail net mode blocklist       # until the VM stops
    t3jail net mode -p open         # also after restarts
    t3jail net mode -p allowlist    # the default

- `allowlist`: only what entries allow; blocks win.
- `blocklist`: any name that is not blocked, on every TCP and UDP port, but
  only at the addresses the VM's DNS returned for it, so hard-coded
  addresses and other resolvers (including DNS over HTTPS) find nothing
  open. An address stays open for a day after its last lookup. This is a
  guardrail rather than a wall: a name the VM controls, or a service like
  nip.io, can still point at a blocked name's address. Address blocks are
  enforced either way.
- `open`: any internet destination on any port and protocol; neither allows
  nor blocks apply.

In every mode this machine, your LAN and the other blocked ranges stay
blocked unless an address entry allows them. Leaving open mode cuts the
connections the new mode does not allow.

### Shared directories

    t3jail mount add ~/src/project                 # same path in the VM
    t3jail mount add --ro ~/datasets:/data --persist
    t3jail mount remove /data                      # --force if it is busy

Files the VM creates are owned by you on the host. `--ro` is enforced on the
host, so even root in the VM cannot write. `--persist` mounts it at every
start.

### Resources

`resize` changes vCPUs and RAM within the maximums set at start (by default
the host's CPU count and RAM). Memory can shrink back to the part fixed at
start, a quarter of the start size and at least 1G. Shrinking is best effort
and can take minutes.

`nested_virt = true` in config.toml gives the VM `/dev/kvm`, so agents can run
their own VMs. The host's `kvm_intel` or `kvm_amd` module must have nested
virtualization enabled (`nested=1`, the default on recent kernels); `start`
checks this. It applies from the next start, and never to the rescue system.

The VM hands unused RAM back to the host in blocks of 64 KiB or larger
(virtio free page reporting) and can reuse it whenever needed. With reporting
active, the guest requests reclaim of 2% of its file cache every 10 seconds
while keeping a 256 MiB floor. Reclaim pauses for a minute when memory stalls
or file refaults spike. Configure it under `t3jail.memoryReclaim` in the guest.
Set `free_page_reporting = false` in host config.toml to turn reporting off
from the next start. Changes to the guest's
`page_reporting.page_reporting_order` kernel parameter take effect on reboot.

### The VM's own configuration

The VM is self-contained: its own `/nix/store`, bootloader and
`/etc/nixos` flake, which imports this repository's guest module. Agents can
change it and run `sudo nixos-rebuild switch --flake /etc/nixos`; the result
persists. `/etc/nixos` is a git repository; `t3jail config pull` clones or
updates a copy on the host (default in the state directory, or `--dir`), and
`t3jail config push [--switch]` sends your commits back and optionally
rebuilds.

### Git repositories in the VM

Agents commit in the VM, which has none of your credentials. To publish their
work, bring it to a host checkout and push from there. A repository in the
VM is a git remote with the URL `t3jail::<repo>`, where `<repo>` is a folder
name in the VM's `~/.t3/projects` (where T3 Code puts projects) or an
absolute path:

    cd ~/src/project
    t3jail git remote add            # remote "t3jail" for ~/.t3/projects/project
    git fetch t3jail
    git log -p main..t3jail/main     # review what came in
    git merge --ff-only t3jail/main
    git push                         # to your usual remote
    git push t3jail HEAD:fix-typo    # send host commits to a VM branch
    git clone t3jail::other-project  # works without a checkout too

git reaches the VM through `git-remote-t3jail`, which the package installs
next to `t3jail` (`nix run` does not put it on PATH). It uses t3jail's own
SSH connection; your git config and `~/.ssh` are not involved. A push to the
branch the VM has checked out updates its work tree, and is refused while
that has uncommitted changes. Only commits are transferred, never git config
or hooks.

### T3 Code

The server listens in the VM and is forwarded to `127.0.0.1:37730` on the host
(`[t3] host_port` in config.toml). T3's own pairing tokens control access:
`t3jail pair` prints a one-time link. In the T3 Code desktop app, add it under
Settings > Connections.

Turn off the desktop app's local environment in its settings. It runs agents
directly on the host, outside the VM, and the app shows it next to the VM.

To use it from other devices, list more host addresses in `[t3] listen`,
e.g. your Tailscale IP:

    [t3]
    listen = ["127.0.0.1", "100.101.102.103"]

An address the host does not have yet (Tailscale still connecting) works as
soon as it appears; `start` and `status` point out such addresses, in case of
a typo. Wildcards like `0.0.0.0` are refused. For a client elsewhere, replace
`http://127.0.0.1:37730` in the pairing link with the address it uses.
Alternatively, `tailscale serve --bg http://127.0.0.1:37730` publishes the
port to your tailnet with HTTPS and needs no change here.

## Recovery

If the VM no longer boots after a configuration change:

1. One-off: `t3jail start`, then `t3jail console` and pick an earlier
   generation in the boot menu (3 seconds).
2. Otherwise `t3jail stop --force && t3jail start --rescue`. This boots a
   NixOS from RAM, built from this repository and not from the VM's
   configuration, with the VM's disk attached but not mounted. `t3jail
   console` logs in as root and shows recipes: make an earlier generation the
   default, or fix `/etc/nixos` and rebuild with `nixos-enter`. Then
   `t3jail stop && t3jail start`.

The rescue system's store is in its initrd, so it boots with fixed memory
(no live memory resize) of at least 2G, and without persisted mounts.

## Security model

The VM is the boundary. Agents have root inside it; assume they control
everything there, including the T3 server. What they can still affect on the
host:

1. **Shared directories.** Writable unless `--ro`. Files agents write there,
   such as `.envrc`, git hooks or a `flake.nix` with a `shellHook`, run on the
   host when you use those tools in that directory. Review before you do.
2. **`config pull` and `t3jail::` remotes.** What you fetch is written by
   agents. Git transfers neither hooks nor `.git/config`, but review the
   commits before building or running them, evaluating them with Nix or
   allowing them with direnv on the host. The remote helper masks control
   characters in everything git may print from the VM, such as ref names,
   rejection reasons and `remote:` messages.
3. **The desktop app** talks to a server the agents control. Keep the app's
   local environment off (the app lets you switch it back on), and
   keep T3's "linked environments" and T3 Connect off: they let one
   environment's agents run work in another.
4. **Allowed destinations can receive data.** Agents can, for example, push to
   GitHub if it is allowed and they have credentials.
5. **Networks the host reaches through a router or VPN** are not detected as
   host networks; only the host's addresses and directly attached networks
   are. Private ranges are blocked regardless, but if a VPN routes public
   address space (an employer's network, say) and an allowed name resolves
   into it, the VM can reach it there.
6. **Escape bugs.** A bug in cloud-hypervisor or virtiofsd that lets the guest
   out gives code execution as your user. cloud-hypervisor runs with no
   capabilities in its own user and network namespace; virtiofsd runs in its
   namespace sandbox. With `nested_virt`, the host kernel's nested KVM code is
   exposed to the guest too, and a bug there reaches the host kernel.

The T3 port is reachable by other local users, and by anything that can reach
the other addresses in `[t3] listen`; T3's pairing tokens protect it. All
other control sockets are readable only by you.

## Verifying it

Automated: `go test ./...`, and `nix flake check`, which runs an end-to-end
NixOS test (it needs KVM inside a VM, i.e. nested virtualization): boot,
the network filter with IPv4 and IPv6, mounts, resize, restarts,
config pull/push and the rescue system.

By hand, after `t3jail start`:

1. `t3jail ssh -- curl -sI https://github.com` succeeds;
   `t3jail ssh -- curl -sI https://example.com` fails at once, and
   `t3jail net log` shows example.com refused.
2. `t3jail net allow example.com`: the same curl succeeds.
   `t3jail net remove example.com`: it fails again.
3. `t3jail ssh -- curl -m5 http://<your router>` and
   `http://<this machine's LAN address>` fail.
4. `mkdir -p ~/tmp/x && t3jail mount add ~/tmp/x:/work`, then
   `t3jail ssh -- touch /work/f`: `~/tmp/x/f` is owned by you.
5. `t3jail resize --cpu 2 --mem 4G`; `t3jail ssh -- nproc` prints 2.
6. `t3jail pair`: add the link in the desktop app; `ls ~` in a new thread
   on the VM's environment lists the VM's home directory.

## Development

See [AGENTS.md](AGENTS.md).
