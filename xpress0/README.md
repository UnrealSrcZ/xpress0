# xpress0

An android DDoS (Distributed denial of service) botnet for educational purposes.

## Architecture

```
main.cpp  ──►  persistence.cpp  ──►  Copies binary + init scripts to survive reboots
   │
   ├──────►  serverconn.cpp   ──►  C2 protocol: ECDH handshake → encrypted command channel
   │                                  │
   │                                  └──►  client.cpp  (21 attack vectors)
   │
   └──────►  spreader.cpp     ──►  Background scanner: ADB + Telnet + honeypot detection
              emulator.cpp    ──►  Browser emulator + Cloudflare JS challenge solver
```

## How it works

### 1. Entry (`src/main.cpp`)

- Checks for root access via KSU, Magisk, or APatch marker files
- Anti-VM detection (QEMU pipes, Goldfish CPU)
- Anti-debug (TracerPid check, ptrace block)
- Double-forks to daemonize
- Renames process to `surfaceflinger`, wipes cmdline
- Runs persistence, then enters C2 loop

### 2. C2 Protocol (`src/serverconn.cpp`)

The handshake uses **Curve25519 ECDH** with server public key pinning:

1. Client generates ephemeral keypair, sends public key + nonce
2. Server generates ephemeral keypair, computes shared secret using its static key
3. Server sends back ephemeral PK + authentication token
4. Client verifies server knows the pinned static key
5. Both derive **ChaCha20-Poly1305** session keys

All subsequent messages are AEAD-encrypted with monotonic sequence numbers (replay-proof).

Fallback connections: 3 clearnet domains → .onion via SOCKS5 (Tor).

### 3. Attack Vectors (`src/client.cpp`)

| Category | Vector | Description |
|----------|--------|-------------|
| L4 TCP | `tcpflood` | 256 concurrent non-blocking connects, batch poll+send |
| L4 TCP | `synflood` | 1024 non-blocking SYN connects per batch |
| L4 TCP | `ackflood` | 1024 connect + tiny probe + RST |
| L4 TCP | `rstflood` | 512 non-blocking connect + SO_LINGER close batch |
| L4 TCP | `homehold` | Slow connection exhaustion, 2048 concurrent half-open |
| L4 UDP | `udpflood` | sendmmsg x64 batch, pre-computed payload |
| L4 UDP | `udppps` | 64-byte high-PPS packets, sendmmsg batch |
| L4 UDP | `stompflood` | Variable 32-256 byte random payloads (Mirai-style) |
| L3/4 Raw | `icmpflood` | Raw ICMP echo request, x32 sendmmsg batch |
| L3/4 Raw | `greflood` | Raw GRE (protocol 47) tunnel flood, bypasses HTTP filters |
| L4 DNS | `dnswatertorture` | Random subdomain ANY queries to authoritative NS |
| L7 HTTP | `slowloris` | 2048 incomplete GET requests, server waits for timeout |
| L7 HTTP | `bypasshttp` | Full header randomization: method/path/UA/cookie/referer/X-header |
| L7 HTTPS | `tlsflood` | 128 concurrent TLS 1.2 ClientHello handshakes |
| L7 HTTP/2 | `h2rapidreset` | Pre-computed 128-stream HEADERS+RST_STREAM pairs |
| L7 Generic | `emulator` | Mini-browser: cookie jar, redirect follow, form submit |
| Game | `vsel` | Valve Source Engine A2S_INFO/A2S_RULES query flood |
| Game | `ovhflood` | OVH game-protocol pattern (null + random payloads) |
| Game | `fivemflood` | FiveM/RedM getinfo query flood |
| Game | `ts3flood` | TeamSpeak3 init probe flood |
| Game | `minecraftping` | Minecraft handshake + status request flood |

### 4. Persistence (`src/persistence.cpp`)

Copies itself to multiple locations:
- `/data/local/tmp/systemflingerdaemonmanager`
- `/data/local/tmp/.systemflinger`
- `/data/adb/xpress0d`

Writes init scripts triggered at boot:
- `/data/adb/service.d/initd_system.sh`
- `/data/adb/post-fs-data.d/system_check.sh`
- `/data/adb/service.d/watchdog_xp0.sh` (respawns every 10 min)

Injects launch line into other KSU module shell scripts.
Creates fake module at `/data/adb/modules/xp0system/`.

**Self-mutation:** Each binary copy gets 0-255 random bytes appended — unique hash per installation.

### 5. Spreader (`src/spreader.cpp`)

**ADB scanning:** Ports 5555, 5037, 6155. Pushes binary via base64 shell injection.

**Telnet scanning:** Port 23. 8 usernames × 32 passwords

**Honeypot detection:**
- Banner signatures: cowrie, kippo, dionaea, glutton, honSSH
- Timing: <2ms response = likely honeypot

**Internet scanning:** Random global IPv4 (RFC 1918/multicast/reserved filtered). Every 3rd tick.

**Linux backdoor:** On successful Telnet login, injects: crontab, /etc/crontab @reboot, init.d script, systemd service, SSH authorized_keys.

### 6. Browser Emulator (`src/emulator.cpp`)

- Cookie jar per host (store/retrieve/parse Set-Cookie)
- Follows HTTP 301/302/303/307/308 redirects
- Parses HTML forms (action attribute) and auto-submits POST requests
- **Cloudflare challenge solver**: detects `jschl_vc`/`pass`/`s` parameters, computes the JS challenge answer, submits to `/cdn-cgi/l/chk_jschl`, receives `cf_clearance` cookie
- Detects reCAPTCHA/hCaptcha on page

### 7. C2 Server (`ext_server/server.cpp`)

CLI commands:
```
list                — show connected bots with count
attack <m> <h> <p> <d> — send one attack to all bots
attackn <n> <m> <h> <p> <d> — send attack to N bots only
target <h> <p> <d> — TCP+UDP+SYN combo
broadcast <text>   — send raw command to all bots
spreaderon          — enable spreader on all bots
spreaderoff         — disable spreader on all bots
targetip <ip>       — infect specific IP via all bots
stop                — stop all running attacks
killall             — self-destruct all bots + delete persistence
```

## Cryptographic Details (`include/crypto.h`)

- **Key exchange:** Curve25519 ECDH (Montgomery ladder, 5×51-bit limb representation)
- **Stream cipher:** ChaCha20 (20 rounds, 256-bit key, 96-bit nonce)
- **MAC:** Poly1305 (one-time authenticator, 128-bit tag)
- **AEAD:** Encrypt-then-MAC with ChaCha20-Poly1305
- **KDF:** ChaCha20-based key derivation

On 64-bit platforms: uses `__int128` for field arithmetic (ARM64, x86_64).
On 32-bit platforms: falls back to XOR stream cipher.

## Obfuscation (`include/obfusheader.h`)

- Anti-debug: reads `/proc/self/status` TracerPid
- Anti-VM: checks `/dev/qemu_pipe`, `/dev/socket/qemud`, Goldfish in cpuinfo
- Self-hiding: renames `/proc/self/comm`, wipes `/proc/self/cmdline`

## Building

Requires Android NDK r26d at `~/Android/Sdk/ndk/` or set `ANDROID_NDK_HOME`.

```bash
./build.sh
```

Outputs:
- `out/arm64/systemflingerdaemonmanager` — ARM64 binary
- `out/x86_64/systemflingerdaemonmanager` — x86_64 binary
- `out/xp0system.zip` — KSU/Magisk/APatch flashable module

## C2 Server

```bash
cd ext_server && make && ./c2server
```

Listens on port 6777. can be changed. Prints server public key on startup — copy into `src/serverconn.cpp:GServerPk[]` before building clients.
