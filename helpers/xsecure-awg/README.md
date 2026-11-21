# xsecure-awg

Standalone AmneziaWG userspace netstack + loopback SOCKS5 sidecar for `xsecure`.

## Overview

`xsecure-awg` runs `amneziawg-go` with its userspace gVisor netstack (`tun/netstack`) and exposes an authenticated loopback SOCKS5 proxy (TCP `CONNECT` and UDP `ASSOCIATE`). There is no OS TUN adapter or kernel driver; `sing-box` routes proxied traffic into this SOCKS5 listener while excluding `xsecure-awg.exe` by `process_path`.

## License

`xsecure-awg` is licensed under **GPL-3.0-or-later** (see [LICENSE](LICENSE)) because it links `amneziawg-go` (MIT) and `gvisor.dev/gvisor` (`Apache-2.0`), per [ADR 0008](../../docs/adr/0008-license-gpl-2.md). It is built as a separate executable and never shares code with `GPL-2.0-only` components.

## Build

```powershell
go build -trimpath -ldflags="-s -w" -o xsecure-awg.exe .
```

## Usage

```powershell
xsecure-awg.exe -config path\to\awg.json
```

When ready, it prints:

```text
xsecure-awg listening on 127.0.0.1:<port>
```

### Configuration (`awg.json`)

```json
{
  "listen": "127.0.0.1:1080",
  "username": "xsecure",
  "password": "secret",
  "private_key": "<base64-32-byte-key>",
  "peer_public_key": "<base64-32-byte-key>",
  "pre_shared_key": "<optional-base64-32-byte-key>",
  "endpoint": "198.51.100.1:51820",
  "local_addresses": ["10.0.0.2/32"],
  "mtu": 1420,
  "jc": 4,
  "jmin": 40,
  "jmax": 70,
  "s1": 0,
  "s2": 0,
  "h1": 1,
  "h2": 2,
  "h3": 3,
  "h4": 4
}
```

- `listen` must be a loopback address (`127.0.0.1:<port>` or `[::1]:<port>`).
- `username` / `password`: when either is non-empty, RFC 1929 username/password authentication is required using constant-time comparison.
- `jc`, `jmin`, `jmax`, `s1`, `s2`, `h1`..`h4` are optional AmneziaWG obfuscation parameters and are omitted from UAPI configuration when `nil`.
- Supports SOCKS5 `CONNECT` (IPv4, IPv6, and domain names resolved through the tunnel netstack) and `UDP ASSOCIATE` (packet relay over `net.ListenPacket` on loopback paired with tunnel UDP sockets).
