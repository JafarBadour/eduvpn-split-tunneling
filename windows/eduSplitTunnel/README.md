# Per-app split tunneling: driver

Per-app split tunneling on Windows needs a kernel network driver, and Windows (with Secure Boot on)
only loads drivers that Microsoft has signed. This directory therefore carries **Mullvad's split
tunnel driver as Mullvad built and Microsoft signed it**, unmodified, and drives it from our side.

| Path | What |
| --- | --- |
| `driver/x64/` | `mullvad-split-tunnel.sys/.cat/.inf` v1.3.0.0, from [mullvad/mullvadvpn-app-binaries](https://github.com/mullvad/mullvadvpn-app-binaries) commit `5b6f46cd` (`x86_64-pc-windows-msvc/split-tunnel/`). The `.sys` carries an embedded *Microsoft Windows Hardware Compatibility Publisher* signature. |
| `include/` | The driver's public interface headers (`src/defs/`), unmodified from [mullvad/win-split-tunnel](https://github.com/mullvad/win-split-tunnel) tag `v1.3.0.0`, the source of that binary. |
| `ctl/eduSTCtl.cpp` | Manual test tool (ours). |
| `LICENSE-GPL.md`, `LICENSE-MPL.txt` | The driver's licence: GPL-3.0 or MPL-2.0, at your option. Its source is at the tag above. |

## Including apps instead of excluding them

The driver is built to *exclude* apps from a tunnel: it redirects their sockets from the "tunnel"
address to the "internet" address and blocks them on the former. Registering the addresses the
other way round — the LAN adapter as "tunnel", the VPN adapter as "internet" — makes it *include*
the configured apps instead: their sockets are bound to the VPN adapter and blocked on the LAN
adapter. Everything else follows the routing table, in which the VPN adapter only has a default
route with a worse metric than the LAN's. Windows' strong host model sends traffic from the VPN
address out through the VPN adapter.

The DNS lookups of included apps go through the system's DNS client service, which is not an
included app, so names are resolved outside the VPN even though the connections then go through it.

## Limitations

- The device name (`\\.\MULLVADSPLITTUNNEL`) is fixed by the signed binary. Mullvad VPN uses the
  same driver and device; the two cannot do split tunneling at the same time.
- x64 only so far.
