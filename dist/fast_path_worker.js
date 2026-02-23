"use strict";
// ============================================================================
// fast_path_worker.ts — Worker thread: flow tracking + DPI + rule check
//
// Loaded as a Worker by dpi_engine.ts.  One instance per logical FP slot.
// Each worker owns its own flow table — no shared state, no locks needed.
// ============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
const worker_threads_1 = require("worker_threads");
const types_1 = require("./types");
const sni_extractor_1 = require("./sni_extractor");
const rules_1 = require("./rules");
// ─── Initialisation ──────────────────────────────────────────────────────────
if (!worker_threads_1.parentPort) {
    throw new Error('fast_path_worker must be loaded as a Worker thread');
}
const rules = rules_1.RuleManager.fromData(worker_threads_1.workerData.rules);
const workerId = worker_threads_1.workerData.workerId;
// Per-worker flow table — keyed by canonical five-tuple string
const flowTable = new Map();
// TCP flag bit masks
const TCP_SYN = 0x02;
const TCP_ACK = 0x10;
const TCP_FIN = 0x01;
const TCP_RST = 0x04;
// ─── Flow table helpers ───────────────────────────────────────────────────────
function getOrCreateFlow(tuple) {
    const key = (0, types_1.fiveTupleKey)(tuple);
    let flow = flowTable.get(key);
    if (!flow) {
        flow = (0, types_1.createFlowEntry)(tuple);
        flowTable.set(key, flow);
    }
    return flow;
}
// ─── TCP state machine ────────────────────────────────────────────────────────
function updateTCPState(flow, tcpFlags) {
    if (tcpFlags & TCP_SYN) {
        if (tcpFlags & TCP_ACK) {
            flow.synAckSeen = true;
        }
        else {
            flow.synSeen = true;
        }
    }
    if (flow.synSeen && flow.synAckSeen && (tcpFlags & TCP_ACK)) {
        if (flow.state === types_1.ConnectionState.NEW) {
            flow.state = types_1.ConnectionState.ESTABLISHED;
        }
    }
    if (tcpFlags & TCP_FIN) {
        flow.finSeen = true;
    }
    if (tcpFlags & TCP_RST) {
        flow.state = types_1.ConnectionState.CLOSED;
    }
    if (flow.finSeen && (tcpFlags & TCP_ACK)) {
        flow.state = types_1.ConnectionState.CLOSED;
    }
}
// ─── Payload inspection ───────────────────────────────────────────────────────
function inspectPayload(flow, buf, payloadOffset, payloadLength, dstPort, srcPort) {
    if (payloadLength === 0 || payloadOffset + payloadLength > buf.length)
        return;
    // 1. TLS SNI — try on port 443 or any payload ≥ 50 bytes (could be non-standard HTTPS)
    if (dstPort === 443 || payloadLength >= 50) {
        const sni = (0, sni_extractor_1.extractSNI)(buf, payloadOffset, payloadLength);
        if (sni) {
            flow.sni = sni;
            flow.appType = (0, types_1.sniToAppType)(sni);
            flow.state = types_1.ConnectionState.CLASSIFIED;
            return;
        }
    }
    // 2. HTTP Host header — port 80 (unencrypted HTTP)
    if (dstPort === 80) {
        const host = (0, sni_extractor_1.extractHTTPHost)(buf, payloadOffset, payloadLength);
        if (host) {
            flow.sni = host;
            flow.appType = (0, types_1.sniToAppType)(host);
            flow.state = types_1.ConnectionState.CLASSIFIED;
            return;
        }
    }
    // 3. DNS — port 53 (UDP or TCP)
    if (dstPort === 53 || srcPort === 53) {
        const domain = (0, sni_extractor_1.extractDNSQuery)(buf, payloadOffset, payloadLength);
        if (domain) {
            flow.sni = domain;
            flow.appType = types_1.AppType.DNS;
            flow.state = types_1.ConnectionState.CLASSIFIED;
            return;
        }
    }
    // 4. Port-based fallback (no payload signature found)
    if (flow.appType === types_1.AppType.UNKNOWN) {
        if (dstPort === 80)
            flow.appType = types_1.AppType.HTTP;
        if (dstPort === 443)
            flow.appType = types_1.AppType.HTTPS;
    }
}
// ─── Message handler ──────────────────────────────────────────────────────────
worker_threads_1.parentPort.on('message', (msg) => {
    // ── Shutdown ────────────────────────────────────────────────────────────
    if (msg.type === 'shutdown') {
        process.exit(0);
    }
    // ── Runtime rule update ─────────────────────────────────────────────────
    if (msg.type === 'rule') {
        switch (msg.action) {
            case 'blockIp':
                rules.blockIp(msg.value);
                break;
            case 'unblockIp':
                rules.unblockIp(msg.value);
                break;
            case 'blockApp':
                rules.blockApp(msg.value);
                break;
            case 'unblockApp':
                rules.unblockApp(msg.value);
                break;
            case 'blockDomain':
                rules.blockDomain(msg.value);
                break;
            case 'unblockDomain':
                rules.unblockDomain(msg.value);
                break;
            case 'blockPort':
                rules.blockPort(msg.value);
                break;
            case 'unblockPort':
                rules.unblockPort(msg.value);
                break;
        }
        return;
    }
    // ── Packet processing ────────────────────────────────────────────────────
    if (msg.type === 'packet') {
        // Wrap the transferred ArrayBuffer as a Buffer (zero-copy view)
        const buf = Buffer.from(msg.data);
        const tuple = {
            srcIp: msg.srcIp,
            dstIp: msg.dstIp,
            srcPort: msg.srcPort,
            dstPort: msg.dstPort,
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
        if (flow.state === types_1.ConnectionState.BLOCKED) {
            const result = {
                type: 'result',
                id: msg.id,
                forward: false,
                appType: flow.appType,
                sni: flow.sni,
            };
            worker_threads_1.parentPort.postMessage(result);
            return;
        }
        // DPI — only inspect while not yet classified
        if (flow.state !== types_1.ConnectionState.CLASSIFIED && msg.payloadLength > 0) {
            inspectPayload(flow, buf, msg.payloadOffset, msg.payloadLength, msg.dstPort, msg.srcPort);
        }
        // Rule check
        const blockReason = rules.shouldBlock(msg.srcIp, msg.dstPort, flow.appType, flow.sni);
        if (blockReason) {
            flow.state = types_1.ConnectionState.BLOCKED;
        }
        const result = {
            type: 'result',
            id: msg.id,
            forward: blockReason === null,
            appType: flow.appType,
            sni: flow.sni,
        };
        worker_threads_1.parentPort.postMessage(result);
    }
});
