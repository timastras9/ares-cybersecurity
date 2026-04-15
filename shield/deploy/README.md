# Shield — Deployment

Shield is a pure-Python-stdlib reverse proxy WAF. Zero pip dependencies,
zero native extensions, zero platform-specific code. Runs on anything
that has a Python 3.11+ interpreter.

## Quick path by platform

### Linux server (systemd)

```bash
# 1. Put the code in /opt/shield
sudo mkdir -p /opt/shield
sudo cp -r shield engine /opt/shield/
sudo useradd -r -s /sbin/nologin -d /opt/shield shield
sudo chown -R shield:shield /opt/shield

# 2. Drop the unit file
sudo cp shield/deploy/shield.service /etc/systemd/system/

# 3. Start
sudo systemctl daemon-reload
sudo systemctl enable --now shield

# 4. Verify
curl http://127.0.0.1:9091/shield/health
journalctl -u shield -f
```

The systemd unit ships with the hardening sandbox:
`ProtectSystem=strict`, `NoNewPrivileges`, `SystemCallFilter`,
`CapabilityBoundingSet=` (drops everything), `MemoryDenyWriteExecute`,
and a read-write path scoped to `data/`. Shield runs as a dedicated
system user with no shell.

Tested on: Ubuntu 22.04/24.04, Debian 12, RHEL 9, Fedora 40, Amazon
Linux 2023, Alpine (with `systemd-compat`), Arch, CoreOS. Works on
x86\_64, aarch64 (Graviton, Raspberry Pi), and riscv64.

### Docker / OCI

```bash
docker build -f shield/deploy/Dockerfile -t nsicorp/shield:latest .
docker run -d --name shield -p 9091:9091 \
    -e SHIELD_UPSTREAM=http://host.docker.internal:8000 \
    -v $(pwd)/data/shield_state:/app/data/shield_state \
    nsicorp/shield:latest
```

The image is a `python:3.11-slim` base (~120 MB) with only the Shield
source copied in. Multi-arch build works out of the box with buildx:

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
    -f shield/deploy/Dockerfile -t nsicorp/shield:latest --push .
```

Deploy to Kubernetes as a sidecar to the upstream pod, or to ECS/
Fargate/Cloud Run as a standalone service.

### macOS (Intel or Apple Silicon)

macOS ships Python 3 in `/usr/bin/python3`. No Homebrew needed.

**User-level agent** (recommended, runs when you log in):

```bash
mkdir -p /opt/shield && cp -r shield engine /opt/shield/
cp shield/deploy/org.nsicorp.shield.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/org.nsicorp.shield.plist
launchctl start org.nsicorp.shield
```

**System-wide daemon** (runs at boot, requires root):

```bash
sudo cp shield/deploy/org.nsicorp.shield.plist /Library/LaunchDaemons/
sudo chown root:wheel /Library/LaunchDaemons/org.nsicorp.shield.plist
sudo launchctl load /Library/LaunchDaemons/org.nsicorp.shield.plist
```

Verify: `curl http://127.0.0.1:9091/shield/health`

Works identically on M1/M2/M3/M4 Apple Silicon and Intel — Shield has
zero native code so there's nothing to recompile.

### Windows server

Shield runs on Windows via Python 3 from python.org or the Microsoft
Store. For service management, register it with NSSM or use a Task
Scheduler "At startup" trigger:

```powershell
# Install Python 3.11+ from python.org, then:
nssm install Shield "C:\Python311\python.exe" `
    "C:\shield\shield\shield.py --listen 0.0.0.0:9091 --upstream http://127.0.0.1:9090"
nssm start Shield
```

### iPhone / iPad (iOS / iPadOS)

iOS does not allow running arbitrary Python processes on-device, so
Shield's Python source cannot run directly on an iPhone. Three paths
get Shield-level protection to iOS users:

#### 1. Transparent VPN to a Shield host (works today)

Most practical: run Shield on a Mac / Linux box the phone routes
through via WireGuard, Tailscale, or the built-in iOS VPN profile.
Traffic from the device transits Shield before reaching the internet;
Shield filters bad requests before they leave the network. This is
the same pattern corporate MDM deployments use and requires no code
changes on iOS.

```
iPhone  →  WireGuard tunnel  →  Shield host  →  upstream API
```

For NSI customers running Shield in their data center, deploy a
corporate VPN profile that routes office/remote device traffic through
Shield. Zero on-device footprint.

#### 2. iOS Network Extension content filter (native rewrite)

For on-device filtering without a VPN, Shield's rule engine needs to
be rewritten as a `NEFilterDataProvider` in Swift/Objective-C. The
rewrite is straightforward because the core of Shield is:

- a normalization pipeline (NFKC + homoglyph table + URL decode),
  all of which exist in `Foundation.CFString` and `Foundation.NSURL`,
- a set of `NSRegularExpression` compiled rules,
- an HTTP request parser (already available in `URLSession` and
  `NEFilterFlow`).

The rule definitions would ship as a JSON file the Swift target
reads at startup — NOT a code port of the Python source. This keeps
the Python version as the authoritative rule store and auto-syncs
to iOS via an App Store or enterprise distribution update.

Requires the `com.apple.developer.networking.networkextension`
entitlement (Apple must approve the use case — typical for
enterprise MDM or content-filtering products).

#### 3. Safari Content Blocker extension

For web-browsing protection specifically, the subset of Shield rules
that match on URL path + query string can be exported as a Safari
Content Blocker JSON manifest. This ships inside a normal iOS app
and doesn't need the Network Extension entitlement — every iPhone
can install it from the App Store.

Limited scope (Safari-only, URL-matching only, no body inspection,
no response-level blocking), but a real defensive layer for
consumer-grade deployment.

## Platform matrix

| Platform             | Path                         | Status          |
|----------------------|------------------------------|-----------------|
| Linux x86\_64        | systemd unit                 | ✅ production   |
| Linux aarch64        | systemd unit                 | ✅ production   |
| macOS (Intel/M-ser.) | launchd plist                | ✅ production   |
| Windows Server       | NSSM + python.org            | ✅ supported    |
| Docker (any OS)      | python:3.11-slim base        | ✅ production   |
| Kubernetes           | sidecar or standalone Deploy | ✅ production   |
| iOS VPN pass-through | WireGuard → Shield host      | ✅ works today  |
| iOS on-device (NE)   | Swift NEFilterDataProvider   | 🟡 rewrite     |
| iOS Safari blocker   | JSON manifest export         | 🟡 rule subset |
| Android on-device    | VpnService + rules JSON      | 🟡 rewrite     |

Pure stdlib = trivial packaging. The Python process is ~15 MB
resident, handles thousands of RPS on a single core, and scales
horizontally by running N copies behind any L4 load balancer.
