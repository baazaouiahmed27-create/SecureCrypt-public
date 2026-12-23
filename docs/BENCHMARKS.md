# Benchmarks (JVM only — NOT an Android measurement)
Environment: OpenJDK 21, single vCPU server container, 64 MiB in-memory stream, symmetric-key recipient, AES-256-GCM via the JDK provider, first line includes JIT warm-up.

| chunk size | encrypt | decrypt |
|---|---|---|
| 2^16 (64 KiB) | 39 MiB/s (warm-up) | 155 MiB/s |
| 2^20 (1 MiB, default) | 241 MiB/s | 553 MiB/s |
| 2^22 (4 MiB) | 415 MiB/s | 546 MiB/s |

Memory per operation ≈ 2–3 chunk buffers (one-chunk lookahead): ~3 MiB at the default. Phone CPU, battery and large-file (GiB) numbers have **not** been measured; run `com.securecrypt.core.Bench` on target devices.
