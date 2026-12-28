# FilterDNS

**FilterDNS** is a native Rust desktop application (`egui` / `eframe`) combining **DNS Jumper**'s adapter switching and benchmarking workflow with censorship-bypass diagnostics inspired by [v7lthronyx1/filternet](https://github.com/v7lthronyx1/filternet) and a **built-in local encrypted DNS proxy (`127.0.0.1:53`)**.

## Features

- **Multi-Transport Censorship Scanner**: Tests every DNS resolver over `UDP:53`, `TCP:53`, optional alt UDP port (e.g. `5353`), **DoH (RFC 8484 wire over HTTP/2 with HTTP/1.1 fallback & bare-IP pinning)**, and **DoT (`853`)**.
- **Poisoning & Hijack Detection**: Evaluates **returned answer IPs** (never the resolver's own IP) for regional sinkhole prefixes (`10.10.34.*`), forced SafeSearch (`216.239.38.120`), RFC 1918/bogon private hijacks, empty/NXDOMAIN replies, and **Type 65 HTTPS RR stripping**.
- **End-to-End IP-Pinned TLS/HTTP Verification**: Connects directly to resolved IPs on port 443 with target-domain SNI (bypassing OS DNS) and checks HTTP responses for ISP blockpage signatures (`nsv1`, `nsv2`, `mainpolicy`, `peyvandha`, `<title>zmn</title>`, `rkn`, `btk`, `tib`, `5651`, `blockpage`) versus DPI/SNI resets.
- **Honest Actionable Verdicts**:
  - `Full Bypass` — clean DNS + E2E TLS/HTTP verified
  - `Smart-DNS Bypass` — anti-sanction proxy resolves & connects end-to-end
  - `Encrypted-Only` — plain UDP:53 spoofed/blocked, but DoH/DoT/TCP:53 is clean
  - `DNS Clean, DPI Blocked` — DNS is unspoofed, but SNI/DPI blocks HTTPS
  - `Spoofed` — sinkholed, hijacked, forced SafeSearch, or stripped HTTPS RR
  - `Unreachable` — timed out or refused across tested transports
- **Region Presets**: Global, Iran (IR), China (CN), Russia (RU), Turkey (TR), and fully editable Custom presets.
- **Dedicated Anti-Sanction Section**: Tests Smart DNS resolvers (Shecan, 403.online, Electro, Begzar, Radar Game, Shelter, HostIran, Beshkan, DNS Pro, Shatel, Pishgaman + custom DNS) against categorized geo-sanctioned target suites (**Dev & cloud**, **AI**, **Gaming**, **Design & tools**, and user-added **Custom** domains) using path-aware IP-pinned HTTPS verification and automatic **SNI-proxy detection**.
- **Built-In Local DoH/DoT Proxy (`127.0.0.1:53`)**: UDP + TCP stub listener with TTL caching, TXID rewriting, primary/failover encrypted upstreams, live KPI cards, and recent query feed.
- **Windows DNS Jumper Controls**: Adapter selection, 1-click Apply Plain DNS, Windows 11 Native DoH template registration, Flush DNS, Restore DHCP, UAC elevation relaunch, and crash-safe `rollback.json` recovery.
- **Modern Minimal UI**: Graphite/Zinc Dark & Crisp Light themes with `egui` / `eframe`.

## Builds & Downloads

All builds, Clippy checks, and tests run automatically on GitHub Actions (`windows-latest` and `ubuntu-latest`). Download the latest compiled `FilterDNS-windows-x86_64.exe` or `.zip` from the **Actions** tab artifacts (or **Releases** for tagged builds).

## Cross-Platform Architecture

OS-level network adapter switching is abstracted behind the `SystemDnsManager` trait (`src/sys/mod.rs`), with a complete Windows backend (`src/sys/windows.rs`) and ready-to-extend stubs for Linux and macOS (`src/sys/stub.rs`).

## License

MIT
