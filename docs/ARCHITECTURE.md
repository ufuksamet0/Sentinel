# ARCHITECTURE — Sentinel
```mermaid
flowchart LR
  UI[Next.js] --> GW[Go gateway :8090]
  CLI[demo.sh] --> GW
  GW --> SIG[internal/sigma compiler]
  GW --> SCN[internal/scan adapters]
  GW --> MEM[(memory live store)]
  MEM -.-> PG[(Postgres advanced)]
  TOOLS[untrusted logs] -.->|quoted only| GW
```
Trust: internet → GW (auth, validation, audit) → sandbox scanners (local targets only) → PG optional. No external egress in slice.
Tradeoffs: memory-first + PG DDL ready (Nexus pattern); Sigma subset over full engine (rejected ops explicit); synthetic scans labeled (binaries absent here).
