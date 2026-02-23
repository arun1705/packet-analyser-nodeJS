"use strict";
// ============================================================================
// dpi_engine.ts — Main engine: reader + LB dispatch + output writing + report
//
// Architecture:
//   Main thread reads the PCAP file, hashes each packet's five-tuple to pick
//   a worker, and posts the packet (with ArrayBuffer transfer).  Workers run
//   in parallel, classify traffic, apply rules, and post back results.
//   Main thread accumulates stats and writes the output PCAP once all packets
//   have been processed.
// ============================================================================
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.DPIEngine = void 0;
const worker_threads_1 = require("worker_threads");
const path = __importStar(require("path"));
const types_1 = require("./types");
const pcap_reader_1 = require("./pcap_reader");
const packet_parser_1 = require("./packet_parser");
const rules_1 = require("./rules");
// ─── DPIEngine ───────────────────────────────────────────────────────────────
class DPIEngine {
    constructor(config) {
        this.workers = [];
        this.config = config;
        this.ruleManager = new rules_1.RuleManager();
        this.numWorkers = config.numLbs * config.fpsPerLb;
    }
    getRuleManager() { return this.ruleManager; }
    // ── Main entry point ──────────────────────────────────────────────────────
    async processFile(inputFile, outputFile) {
        this.printBanner();
        console.log(`\n[DPIEngine] Processing: ${inputFile}`);
        console.log(`[DPIEngine] Output to:  ${outputFile}\n`);
        // ── Read input PCAP (synchronous — fine for file-based processing) ──────
        const pcap = (0, pcap_reader_1.readPcapFile)(inputFile);
        console.log(`[Reader] Loaded ${pcap.packets.length} packets from file`);
        // ── Statistics ───────────────────────────────────────────────────────────
        const stats = {
            totalPackets: 0,
            totalBytes: 0,
            forwardedPackets: 0,
            droppedPackets: 0,
            tcpPackets: 0,
            udpPackets: 0,
            appCounts: new Map(),
            detectedSNIs: new Map(),
        };
        // Packets to write to the output file (collected as results arrive)
        const outputPackets = [];
        // ── Spawn workers ─────────────────────────────────────────────────────────
        const rulesData = this.ruleManager.toData();
        this.workers = this.spawnWorkers(rulesData);
        // ── Pending-packet tracking ───────────────────────────────────────────────
        // Maps packet id → original RawPacket (needed to write forwarded packets)
        const pendingPackets = new Map();
        let pendingCount = 0;
        let readingDone = false;
        let resolved = false;
        let resolveAll = () => { };
        const allDone = new Promise(res => { resolveAll = res; });
        const tryResolve = () => {
            if (!resolved && readingDone && pendingCount === 0) {
                resolved = true;
                resolveAll();
            }
        };
        // ── Wire up result handlers for every worker ───────────────────────────────
        for (const worker of this.workers) {
            worker.on('message', (result) => {
                const pkt = pendingPackets.get(result.id);
                if (!pkt)
                    return;
                pendingPackets.delete(result.id);
                pendingCount--;
                // Accumulate classification stats
                if (result.appType !== types_1.AppType.UNKNOWN) {
                    stats.appCounts.set(result.appType, (stats.appCounts.get(result.appType) ?? 0) + 1);
                }
                if (result.sni) {
                    stats.detectedSNIs.set(result.sni, result.appType);
                }
                if (result.forward) {
                    stats.forwardedPackets++;
                    outputPackets.push(pkt);
                }
                else {
                    stats.droppedPackets++;
                }
                tryResolve();
            });
            worker.on('error', err => {
                console.error(`[Worker] Error: ${err.message}`);
            });
        }
        // ── Dispatch packets to workers ───────────────────────────────────────────
        let packetId = 0;
        for (const raw of pcap.packets) {
            const parsed = (0, packet_parser_1.parsePacket)(raw);
            // Skip non-IP and non-TCP/UDP packets
            if (!parsed || !parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) {
                continue;
            }
            // Global stats (counted in main thread from parsed headers)
            stats.totalPackets++;
            stats.totalBytes += raw.data.length;
            if (parsed.hasTcp)
                stats.tcpPackets++;
            else if (parsed.hasUdp)
                stats.udpPackets++;
            const id = packetId++;
            pendingPackets.set(id, raw);
            pendingCount++;
            const tuple = {
                srcIp: parsed.srcIp,
                dstIp: parsed.dstIp,
                srcPort: parsed.srcPort,
                dstPort: parsed.dstPort,
                protocol: parsed.protocol,
            };
            // Consistent hashing — same flow always goes to the same worker
            const workerIdx = (0, types_1.fiveTupleHash)(tuple) % this.numWorkers;
            // Create a transferable copy of this packet's data so we can zero-copy
            // hand it off to the worker while keeping the original Buffer intact.
            const ab = raw.data.buffer.slice(raw.data.byteOffset, raw.data.byteOffset + raw.data.byteLength);
            const msg = {
                type: 'packet',
                id,
                srcIp: parsed.srcIp,
                dstIp: parsed.dstIp,
                srcPort: parsed.srcPort,
                dstPort: parsed.dstPort,
                protocol: parsed.protocol,
                tcpFlags: parsed.tcpFlags,
                payloadOffset: parsed.payloadOffset,
                payloadLength: parsed.payloadLength,
                data: ab,
            };
            this.workers[workerIdx].postMessage(msg, [ab]);
        }
        readingDone = true;
        console.log(`[Reader] Dispatched ${packetId} packets to ${this.numWorkers} worker(s)`);
        // Edge case: all packets may already be processed before we set the flag
        tryResolve();
        await allDone;
        // ── Shut down workers ─────────────────────────────────────────────────────
        for (const worker of this.workers) {
            worker.postMessage({ type: 'shutdown' });
        }
        await Promise.all(this.workers.map(w => new Promise(res => w.once('exit', () => res()))));
        // ── Write output PCAP ─────────────────────────────────────────────────────
        (0, pcap_reader_1.writePcapFile)(outputFile, pcap.globalHeader, outputPackets);
        console.log(`[DPIEngine] Wrote ${outputPackets.length} forwarded packet(s) to ${outputFile}`);
        // ── Print final report ────────────────────────────────────────────────────
        this.printReport(stats);
    }
    // ── Worker creation ───────────────────────────────────────────────────────
    spawnWorkers(rulesData) {
        const workers = [];
        // Support both compiled (.js) and ts-node (.ts) execution modes
        const ext = __filename.endsWith('.ts') ? '.ts' : '.js';
        const execArgv = ext === '.ts' ? ['-r', 'ts-node/register'] : [];
        for (let i = 0; i < this.numWorkers; i++) {
            const workerPath = path.join(__dirname, `fast_path_worker${ext}`);
            const worker = new worker_threads_1.Worker(workerPath, {
                workerData: { rules: rulesData, workerId: i },
                execArgv,
            });
            workers.push(worker);
            console.log(`[FP${i}] Started`);
        }
        return workers;
    }
    // ── Reporting ─────────────────────────────────────────────────────────────
    printBanner() {
        const lbs = String(this.config.numLbs).padStart(3);
        const fps = String(this.config.fpsPerLb).padStart(3);
        const total = String(this.numWorkers).padStart(3);
        console.log('');
        console.log('╔══════════════════════════════════════════════════════════════╗');
        console.log('║              DPI ENGINE v1.0  (Node.js / TypeScript)         ║');
        console.log('║               Deep Packet Inspection System                  ║');
        console.log('╠══════════════════════════════════════════════════════════════╣');
        console.log('║ Configuration:                                                ║');
        console.log(`║   Load Balancers:    ${lbs}                                       ║`);
        console.log(`║   FPs per LB:        ${fps}                                       ║`);
        console.log(`║   Total FP threads:  ${total}                                       ║`);
        console.log('╚══════════════════════════════════════════════════════════════╝');
    }
    printReport(stats) {
        const total = stats.totalPackets;
        const dropRate = total > 0
            ? ((100 * stats.droppedPackets) / total).toFixed(2) + '%'
            : '0.00%';
        const ruleStats = this.ruleManager.getStats();
        console.log('');
        console.log('╔══════════════════════════════════════════════════════════════╗');
        console.log('║                    DPI ENGINE STATISTICS                     ║');
        console.log('╠══════════════════════════════════════════════════════════════╣');
        console.log('║ PACKET STATISTICS                                             ║');
        this.row('Total Packets', stats.totalPackets);
        this.row('Total Bytes', stats.totalBytes);
        this.row('TCP Packets', stats.tcpPackets);
        this.row('UDP Packets', stats.udpPackets);
        console.log('╠══════════════════════════════════════════════════════════════╣');
        console.log('║ FILTERING STATISTICS                                          ║');
        this.row('Forwarded', stats.forwardedPackets);
        this.row('Dropped/Blocked', stats.droppedPackets);
        this.rowStr('Drop Rate', dropRate);
        console.log('╠══════════════════════════════════════════════════════════════╣');
        console.log('║ BLOCKING RULES                                                ║');
        this.row('Blocked IPs', ruleStats.blockedIps);
        this.row('Blocked Apps', ruleStats.blockedApps);
        this.row('Blocked Domains', ruleStats.blockedDomains);
        this.row('Blocked Ports', ruleStats.blockedPorts);
        console.log('╚══════════════════════════════════════════════════════════════╝');
        // ── Application classification report ────────────────────────────────────
        if (stats.appCounts.size > 0) {
            const appTotal = [...stats.appCounts.values()].reduce((a, b) => a + b, 0);
            const classified = appTotal - (stats.appCounts.get(types_1.AppType.UNKNOWN) ?? 0);
            const classifiedPct = appTotal > 0 ? ((100 * classified) / appTotal).toFixed(1) : '0.0';
            console.log('');
            console.log('╔══════════════════════════════════════════════════════════════╗');
            console.log('║                APPLICATION CLASSIFICATION REPORT             ║');
            console.log('╠══════════════════════════════════════════════════════════════╣');
            this.row('Total Flows', appTotal);
            this.rowStr('Classified', `${classified} (${classifiedPct}%)`);
            console.log('╠══════════════════════════════════════════════════════════════╣');
            console.log('║                   APPLICATION DISTRIBUTION                   ║');
            console.log('╠══════════════════════════════════════════════════════════════╣');
            const sorted = [...stats.appCounts.entries()].sort((a, b) => b[1] - a[1]);
            for (const [app, count] of sorted) {
                const pct = appTotal > 0 ? (100 * count) / appTotal : 0;
                const pctStr = pct.toFixed(1) + '%';
                const bar = '#'.repeat(Math.min(Math.floor(pct / 2.5), 20));
                const name = (0, types_1.appTypeToString)(app).padEnd(15);
                const cnt = String(count).padStart(8);
                const p = pctStr.padStart(6);
                const b = bar.padEnd(20);
                console.log(`║ ${name}${cnt} ${p} ${b}  ║`);
            }
        }
        // ── Detected SNIs (sample) ────────────────────────────────────────────────
        if (stats.detectedSNIs.size > 0) {
            console.log('╠══════════════════════════════════════════════════════════════╣');
            console.log('║                   DETECTED SNIs (up to 10)                   ║');
            console.log('╠══════════════════════════════════════════════════════════════╣');
            let shown = 0;
            for (const [sni, appType] of stats.detectedSNIs) {
                if (shown++ >= 10)
                    break;
                const line = `${sni}  (${(0, types_1.appTypeToString)(appType)})`;
                console.log(`║  ${line.substring(0, 60).padEnd(60)}  ║`);
            }
        }
        console.log('╚══════════════════════════════════════════════════════════════╝');
        console.log('');
    }
    row(label, value) {
        const l = (label + ':').padEnd(22);
        const v = String(value).padStart(12);
        console.log(`║   ${l}${v}                        ║`);
    }
    rowStr(label, value) {
        const l = (label + ':').padEnd(22);
        const v = value.padStart(12);
        console.log(`║   ${l}${v}                        ║`);
    }
}
exports.DPIEngine = DPIEngine;
