<p align="center">
  <img src="assets/logo.svg" alt="NakedDNS logo" width="128" height="128" />
</p>

# NakedDNS

**Minimal, zero-OS, formally proved authoritative DNS engine** built on [NakedCore](https://github.com/nakedinfra/nakedcore) and [SPARKNaCl](https://github.com/rod-chapman/SPARKNaCl).

No Linux. No BIND. No heap allocations. No compression-pointer loops.

## Architecture

- **`src/nakeddns_wire.{ads,adb}`** — `SPARK_Mode => On`, `Pure` RFC 1035 packet parser & encoder (`A`, `AAAA`, `TXT`, `NXDOMAIN`, `FORMERR`). Hard compression-pointer jump cap (`Max_Jump_Depth = 8`) blocks pointer-loop DoS CVEs.
- **`src/nakeddns_store.{ads,adb}`** — Authoritative record store backed by `NakedCore.Memory.Chunk_Slab`:
  - Allocates **0 chunks** at boot and grows on demand.
  - Generation-tagged handles prevent use-after-free and double-free.
  - TTL expiry reaping automatically reclaims empty chunks back to **0 bytes**.
- **`src/nakeddns_ratelimit.{ads,adb}`** — Bounded, zero-heap per-source-IP token bucket (RRL) against UDP amplification floods.
- **`src/nakeddns_server.{ads,adb}`** — Thin UDP `:53` adapter over `NakedCore.Networking.UDP`.
- **`src/nakeddns_nic_loop.{ads,adb}`** — L2–L4 packet dispatcher (`ARP` + `ICMP Echo` + `UDP :53` + periodic TTL reap tick).
- **`src/nakeddns_virtio_runner.{ads,adb}`** — Live bare-metal binding from `NakedDNS_NIC_Loop` to `NakedCore.Drivers.Virtio.Net` (`x86_64-elf` & `aarch64-elf`).
- **`src/nakeddns_dnssec.{ads,adb}`** — RFC 8080 Ed25519 (Algorithm 15) DNSSEC signing & verification using vendored `SPARKNaCl.Sign` (RFC 4034 `DNSKEY` type 48, `RRSIG` type 46, Appendix B Key Tag).
- **`guest/`** — NakedHyper `Guest ABI v1` freestanding ELF64 entry stubs (`x86_64` & `aarch64`).

## Build & Verify

```bash
# Host build & tests (-gnata, 18/18 checks)
ln -s /path/to/nakedcore vendor/nakedcore
gprbuild -P nakeddns.gpr -p
./build/bin/test_nakeddns

# Bare-metal VirtIO-Net cross-compile check (x86_64 & aarch64)
gprbuild -P nakeddns_baremetal.gpr -XARCH=x86_64 -p -u -c nakeddns_virtio_runner.adb
gprbuild -P nakeddns_baremetal.gpr -XARCH=aarch64 -p -u -c nakeddns_virtio_runner.adb

# Formal verification (gnatprove FSF 16.2.0, --level=2)
gnatprove -P nakeddns.gpr --mode=prove --level=2 -j0 \
  -u nakeddns_wire.adb nakeddns_ratelimit.adb nakeddns_store.adb \
     nakeddns_server.adb nakeddns_nic_loop.adb nakeddns_dnssec.adb
```

## Status (Honest Inventory)

| Component | Status |
| --- | --- |
| `nakeddns_wire` (RFC 1035 codec + pointer-loop guard) | Tested (`-gnata`), **277/277** `gnatprove` proved |
| `nakeddns_dnssec` (RFC 8080 Ed25519 via `SPARKNaCl.Sign`) | Tested (`-gnata`), **78/78** `gnatprove` proved |
| `nakeddns_store` (`Chunk_Slab` + TTL auto-reclaim) | Tested (`-gnata`), **29/29** `gnatprove` proved (1 flow note on loop-cleared `S.Records` in `Init`) |
| `nakeddns_server` (`UDP :53` over `NakedCore.Networking.UDP`) | Tested (`-gnata`), **11/11** `gnatprove` proved |
| `nakeddns_ratelimit` (per-IP token bucket) | Tested (`-gnata`), **5/5** `gnatprove` proved |
| `nakeddns_nic_loop` (`ARP` + `ICMP` + `UDP :53` + `TTL` reap) | Tested (`-gnata`), **1/1** `gnatprove` proved |
| `nakeddns_virtio_runner` (`NakedCore.Drivers.Virtio.Net`) | Cross-compiled clean on `x86_64-elf` & `aarch64-elf` |
| Live QEMU / bare-metal `virtio-net` DNS boot ISO | Planned |

*Total `gnatprove` FSF 16.2.0 result (`--mode=prove --level=2`, 0 errors, 0 warnings, 0 `pragma Assume`): **401/401 checks proved**.*

## License

Apache-2.0 (preserving upstream third-party licenses for vendored `SPARKNaCl`).
