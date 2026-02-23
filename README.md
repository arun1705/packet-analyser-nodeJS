# Packet Analyser — Node.js / TypeScript

A Node.js TypeScript port of the C++ Deep Packet Inspection (DPI) engine.
Reads PCAP files, classifies network traffic (YouTube, Facebook, Netflix, …) via SNI / HTTP Host / DNS inspection, applies blocking rules, and writes a filtered output PCAP.

## Architecture

```
Main thread
  │
  ├─ readPcapFile()        parse PCAP into RawPacket[]
  │
  ├─ parsePacket()         extract Ethernet/IPv4/TCP/UDP headers
  │
  ├─ fiveTupleHash() % N   consistent load-balancing to N workers
  │
  └─ postMessage(packet)   zero-copy ArrayBuffer transfer
          │
          ├─ Worker 0  ──  flow table  ──  DPI  ──  rules  ──  result
          ├─ Worker 1  ──  ...
          └─ Worker N-1

Main thread accumulates results → writes output PCAP → prints report
```

| C++ component           | Node.js equivalent                         |
|-------------------------|--------------------------------------------|
| `std::thread`           | `worker_threads.Worker`                    |
| `TSQueue<Packet>`       | `Worker.postMessage()` + message handlers  |
| `atomic<uint64_t>`      | plain numbers in single-threaded main loop |
| `unordered_map<FiveTuple,…>` | `Map<string, FlowEntry>` per worker   |
| `shared_mutex`          | not needed (no shared state between workers)|
| `optional<T>`           | `T \| null`                                |

## File Structure

```
src/
  types.ts              enums, interfaces, hashing helpers, sniToAppType
  pcap_reader.ts        binary PCAP reader/writer (Buffer API)
  packet_parser.ts      Ethernet/IPv4/TCP/UDP header parser
  sni_extractor.ts      TLS SNI, HTTP Host, DNS query extractors
  rules.ts              IP/App/Domain/Port blocking rule manager
  fast_path_worker.ts   worker thread: flow tracking + DPI + rule check
  dpi_engine.ts         orchestrator: dispatch, collect, output, report
  main.ts               CLI entry point
```

## Prerequisites

- Node.js ≥ 18 (worker_threads built-in)
- npm ≥ 9

## Installation

```bash
cd packet_analyser_nodeJS
npm install
```

## Running

### Development (ts-node, no build step)

```bash
npm run dev -- ../test_dpi.pcap output.pcap --block-app YouTube
```

### Production (compile first)

```bash
npm run build
npm start -- ../test_dpi.pcap output.pcap --block-app YouTube
```

## CLI Reference

```
Usage: ts-node src/main.ts <input.pcap> <output.pcap> [options]

Positional arguments:
  input.pcap           Path to input PCAP file
  output.pcap          Path to write filtered output PCAP

Options:
  --block-ip   <ip>       Block source IP address
  --block-app  <name>     Block application by name
  --block-domain <domain> Block domain (substring match on SNI / Host)
  --block-port <port>     Block destination port number
  --lbs <n>               Number of load-balancer groups  (default: 2)
  --fps <n>               Fast-path workers per LB        (default: 2)
  --verbose               Verbose output
```

### Known application names

`YouTube`, `Google`, `Facebook`, `Instagram`, `WhatsApp`, `Twitter/X`,
`Netflix`, `Amazon`, `Microsoft`, `Apple`, `Telegram`, `TikTok`,
`Spotify`, `Zoom`, `Discord`, `GitHub`, `Cloudflare`, `HTTP`, `HTTPS`, `DNS`

### Examples

```bash
# Block YouTube
npm run dev -- ../test_dpi.pcap out.pcap --block-app YouTube

# Block a specific IP
npm run dev -- ../test_dpi.pcap out.pcap --block-ip 93.184.216.34

# Block all facebook traffic (domain substring match)
npm run dev -- ../test_dpi.pcap out.pcap --block-domain facebook

# Use 4 workers (2 LBs × 2 FPs)
npm run dev -- ../test_dpi.pcap out.pcap --lbs 2 --fps 2

# Combined rules
npm run dev -- ../test_dpi.pcap out.pcap \
  --block-app Netflix \
  --block-domain tiktok \
  --lbs 2 --fps 2
```

## Output Format

The engine prints a box-drawing statistics report identical in layout to the C++ version:

```
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE STATISTICS                     ║
╠══════════════════════════════════════════════════════════════╣
║ PACKET STATISTICS                                             ║
║   Total Packets:              100                        ║
...
╔══════════════════════════════════════════════════════════════╗
║                APPLICATION CLASSIFICATION REPORT             ║
╠══════════════════════════════════════════════════════════════╣
║ YouTube               42   42.0% ################            ║
║ HTTPS                 31   31.0% ############                 ║
...
```

## Worker Communication Protocol

```
Main → Worker:  { type:'packet', id, srcIp, dstIp, srcPort, dstPort,
                  protocol, tcpFlags, payloadOffset, payloadLength,
                  data: ArrayBuffer }   ← transferred (zero-copy)

Worker → Main:  { type:'result', id, forward, appType, sni }

Main → Worker:  { type:'rule', action, value }   ← runtime rule updates
Main → Worker:  { type:'shutdown' }
```
