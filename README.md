# NakedDNS

**Minimal, zero-OS, SPARK-safe authoritative DNS engine** built on [NakedCore](https://github.com/nakedinfra/nakedcore).

No Linux. No BIND. No heap allocations. No compression-pointer loops.

## Architecture

- **`src/nakeddns_wire.{ads,adb}`** — `SPARK_Mode => On`, `Pure` RFC 1035 packet parser & encoder (`A`, `AAAA`, `TXT`, `NXDOMAIN`, `FORMERR`). Hard compression-pointer jump cap (`Max_Jump_Depth = 8`) blocks pointer-loop DoS CVEs.
- **`src/nakeddns_store.{ads,adb}`** — Authoritative record store backed by `NakedCore.Memory.Chunk_Slab`:
  - Allocates **0 chunks** at boot and grows on demand.
  - Generation-tagged handles prevent use-after-free and double-free.
  - TTL expiry reaping automatically reclaims empty chunks back to **0 bytes**.
- **`src/nakeddns_ratelimit.{ads,adb}`** — Bounded, zero-heap per-source-IP token bucket (RRL) against UDP amplification floods.
- **`guest/`** — NakedHyper `Guest ABI v1` freestanding ELF64 entry stubs (`x86_64` & `aarch64`).

## Build & Test

```bash
ln -s /path/to/nakedcore vendor/nakedcore
gprbuild -P nakeddns.gpr -p
./build/bin/test_nakeddns
```

## Status (Honest Inventory)

| Component | Status |
| --- | --- |
| RFC 1035 codec (`A`/`AAAA`/`TXT` + loop guard) | Implemented, tested with `-gnata` |
| Dynamic `Chunk_Slab` record store + TTL auto-reclaim | Implemented, tested with `-gnata` |
| Per-source-IP token bucket (RRL) | Implemented, tested with `-gnata` |
| `Guest ABI v1` entry stubs (`x86_64` & `aarch64`) | Added |
| `nakeddns_server` UDP `:53` adapter over `NakedCore.Networking.UDP` | Implemented, tested with raw Ethernet/IPv4/UDP frames (`-gnata`) |
| `nakeddns_nic_loop` L2–L4 dispatcher (`ARP` + `ICMP` + `UDP :53` + `TTL` reap tick) | Implemented, tested with raw frames (`-gnata`) |
| `virtio-net`/`e1000`/NakedHyper ring binding & DNSSEC signing | Planned |
| Full `gnatprove` proof run | Pending CI / local `gnatprove` |

## License

Apache-2.0
