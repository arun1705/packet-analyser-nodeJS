// ============================================================================
// fast_path_worker.ts — Worker thread: flow tracking + DPI + rule check
//
// Loaded as a Worker by dpi_engine.ts.  One instance per logical FP slot.
// Each worker owns its own flow table — no shared state, no locks needed.
// ============================================================================

import { parentPort, workerData } from 'worker_threads';

import {
  AppType,
  ConnectionState,
  FiveTuple,
  FlowEntry,
  ResultMessage,
  WorkerInMessage,
  fiveTupleKey,
  sniToAppType,
  createFlowEntry,
} from './types';

import {
  extractSNI,
  extractHTTPHost,
  extractDNSQuery,
} from './sni_extractor';

import { RuleManager, RulesData } from './rules';

// ─── Initialisation ──────────────────────────────────────────────────────────

if (!parentPort) {
  throw new Error('fast_path_worker must be loaded as a Worker thread');
}

const rules: RuleManager = RuleManager.fromData(workerData.rules as RulesData);
const workerId: number   = workerData.workerId as number;

// Per-worker flow table — keyed by canonical five-tuple string
const flowTable = new Map<string, FlowEntry>();

// TCP flag bit masks
const TCP_SYN = 0x02;
const TCP_ACK = 0x10;
const TCP_FIN = 0x01;
const TCP_RST = 0x04;

// ─── Flow table helpers ───────────────────────────────────────────────────────

function getOrCreateFlow(tuple: FiveTuple): FlowEntry {
  const key = fiveTupleKey(tuple);
  let flow = flowTable.get(key);
  if (!flow) {
    flow = createFlowEntry(tuple);
    flowTable.set(key, flow);
  }
  return flow;
}

// ─── TCP state machine ────────────────────────────────────────────────────────

function updateTCPState(flow: FlowEntry, tcpFlags: number): void {
  if (tcpFlags & TCP_SYN) {
    if (tcpFlags & TCP_ACK) {
      flow.synAckSeen = true;
    } else {
      flow.synSeen = true;
    }
  }

  if (flow.synSeen && flow.synAckSeen && (tcpFlags & TCP_ACK)) {
    if (flow.state === ConnectionState.NEW) {
      flow.state = ConnectionState.ESTABLISHED;
    }
  }

  if (tcpFlags & TCP_FIN) {
    flow.finSeen = true;
  }

  if (tcpFlags & TCP_RST) {
    flow.state = ConnectionState.CLOSED;
  }

  if (flow.finSeen && (tcpFlags & TCP_ACK)) {
    flow.state = ConnectionState.CLOSED;
  }
}

// ─── Payload inspection ───────────────────────────────────────────────────────

function inspectPayload(
  flow:          FlowEntry,
  buf:           Buffer,
  payloadOffset: number,
  payloadLength: number,
  dstPort:       number,
  srcPort:       number,
): void {
  if (payloadLength === 0 || payloadOffset + payloadLength > buf.length) return;

  // 1. TLS SNI — try on port 443 or any payload ≥ 50 bytes (could be non-standard HTTPS)
  if (dstPort === 443 || payloadLength >= 50) {
    const sni = extractSNI(buf, payloadOffset, payloadLength);
    if (sni) {
      flow.sni     = sni;
      flow.appType = sniToAppType(sni);
      flow.state   = ConnectionState.CLASSIFIED;
      return;
    }
  }

  // 2. HTTP Host header — port 80 (unencrypted HTTP)
  if (dstPort === 80) {
    const host = extractHTTPHost(buf, payloadOffset, payloadLength);
    if (host) {
      flow.sni     = host;
      flow.appType = sniToAppType(host);
      flow.state   = ConnectionState.CLASSIFIED;
      return;
    }
  }

  // 3. DNS — port 53 (UDP or TCP)
  if (dstPort === 53 || srcPort === 53) {
    const domain = extractDNSQuery(buf, payloadOffset, payloadLength);
    if (domain) {
      flow.sni     = domain;
      flow.appType = AppType.DNS;
      flow.state   = ConnectionState.CLASSIFIED;
      return;
    }
  }

  // 4. Port-based fallback (no payload signature found)
  if (flow.appType === AppType.UNKNOWN) {
    if (dstPort === 80)  flow.appType = AppType.HTTP;
    if (dstPort === 443) flow.appType = AppType.HTTPS;
  }
}

// ─── Message handler ──────────────────────────────────────────────────────────

parentPort.on('message', (msg: WorkerInMessage) => {
  // ── Shutdown ────────────────────────────────────────────────────────────
  if (msg.type === 'shutdown') {
    process.exit(0);
  }

  // ── Runtime rule update ─────────────────────────────────────────────────
  if (msg.type === 'rule') {
    switch (msg.action) {
      case 'blockIp':     rules.blockIp(msg.value as number);          break;
      case 'unblockIp':   rules.unblockIp(msg.value as number);        break;
      case 'blockApp':    rules.blockApp(msg.value as AppType);         break;
      case 'unblockApp':  rules.unblockApp(msg.value as AppType);       break;
      case 'blockDomain': rules.blockDomain(msg.value as string);       break;
      case 'unblockDomain': rules.unblockDomain(msg.value as string);   break;
      case 'blockPort':   rules.blockPort(msg.value as number);         break;
      case 'unblockPort': rules.unblockPort(msg.value as number);       break;
    }
    return;
  }

  // ── Packet processing ────────────────────────────────────────────────────
  if (msg.type === 'packet') {
    // Wrap the transferred ArrayBuffer as a Buffer (zero-copy view)
    const buf = Buffer.from(msg.data);

    const tuple: FiveTuple = {
      srcIp:    msg.srcIp,
      dstIp:    msg.dstIp,
      srcPort:  msg.srcPort,
      dstPort:  msg.dstPort,
      protocol: msg.protocol,
    };

    const flow = getOrCreateFlow(tuple);
    flow.lastSeen = Date.now();
    flow.packetsIn++;
    flow.bytesIn += buf.length;

    // TCP state machine
    if (msg.protocol === 6) {
      updateTCPState(flow, msg.tcpFlags);
    }

    // If already blocked, fast-drop without re-inspecting
    if (flow.state === ConnectionState.BLOCKED) {
      const result: ResultMessage = {
        type:    'result',
        id:      msg.id,
        forward: false,
        appType: flow.appType,
        sni:     flow.sni,
      };
      parentPort!.postMessage(result);
      return;
    }

    // DPI — only inspect while not yet classified
    if (flow.state !== ConnectionState.CLASSIFIED && msg.payloadLength > 0) {
      inspectPayload(flow, buf, msg.payloadOffset, msg.payloadLength, msg.dstPort, msg.srcPort);
    }

    // Rule check
    const blockReason = rules.shouldBlock(msg.srcIp, msg.dstPort, flow.appType, flow.sni);
    if (blockReason) {
      flow.state = ConnectionState.BLOCKED;
    }

    const result: ResultMessage = {
      type:    'result',
      id:      msg.id,
      forward: blockReason === null,
      appType: flow.appType,
      sni:     flow.sni,
    };
    parentPort!.postMessage(result);
  }
});
