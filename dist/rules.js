"use strict";
// ============================================================================
// rules.ts — IP / App / Domain / Port blocking rule manager
// ============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
exports.RuleManager = void 0;
const types_1 = require("./types");
class RuleManager {
    constructor() {
        this.blockedIps = new Set();
        this.blockedApps = new Set();
        this.blockedDomains = new Set();
        this.blockedPorts = new Set();
    }
    // ── IP ────────────────────────────────────────────────────────────────────
    blockIp(ip) {
        this.blockedIps.add(typeof ip === 'string' ? (0, types_1.parseIpString)(ip) : ip >>> 0);
    }
    unblockIp(ip) {
        this.blockedIps.delete(typeof ip === 'string' ? (0, types_1.parseIpString)(ip) : ip >>> 0);
    }
    isIpBlocked(ip) {
        return this.blockedIps.has(ip >>> 0);
    }
    // ── Application ──────────────────────────────────────────────────────────
    blockApp(app) { this.blockedApps.add(app); }
    unblockApp(app) { this.blockedApps.delete(app); }
    isAppBlocked(app) { return this.blockedApps.has(app); }
    // ── Domain ───────────────────────────────────────────────────────────────
    blockDomain(domain) {
        this.blockedDomains.add(domain.toLowerCase());
    }
    unblockDomain(domain) {
        this.blockedDomains.delete(domain.toLowerCase());
    }
    /** Substring match — a rule of 'facebook' blocks any SNI containing 'facebook'. */
    isDomainBlocked(domain) {
        if (!domain)
            return false;
        const d = domain.toLowerCase();
        for (const rule of this.blockedDomains) {
            if (d.includes(rule) || rule.includes(d))
                return true;
        }
        return false;
    }
    // ── Port ─────────────────────────────────────────────────────────────────
    blockPort(port) { this.blockedPorts.add(port); }
    unblockPort(port) { this.blockedPorts.delete(port); }
    isPortBlocked(port) { return this.blockedPorts.has(port); }
    // ── Combined check ───────────────────────────────────────────────────────
    /**
     * Check whether a packet/flow matches any blocking rule.
     * Returns the first matching reason, or null if allowed.
     */
    shouldBlock(srcIp, dstPort, appType, domain) {
        if (this.isIpBlocked(srcIp)) {
            return { type: 'ip', detail: srcIp.toString() };
        }
        if (this.isPortBlocked(dstPort)) {
            return { type: 'port', detail: dstPort.toString() };
        }
        if (this.isAppBlocked(appType)) {
            return { type: 'app', detail: (0, types_1.appTypeToString)(appType) };
        }
        if (domain && this.isDomainBlocked(domain)) {
            return { type: 'domain', detail: domain };
        }
        return null;
    }
    // ── Statistics / serialisation ────────────────────────────────────────────
    getStats() {
        return {
            blockedIps: this.blockedIps.size,
            blockedApps: this.blockedApps.size,
            blockedDomains: this.blockedDomains.size,
            blockedPorts: this.blockedPorts.size,
        };
    }
    /** Serialise to a plain object safe to pass via workerData. */
    toData() {
        return {
            blockedIps: [...this.blockedIps],
            blockedApps: [...this.blockedApps],
            blockedDomains: [...this.blockedDomains],
            blockedPorts: [...this.blockedPorts],
        };
    }
    /** Reconstruct a RuleManager from a plain RulesData snapshot. */
    static fromData(data) {
        const rm = new RuleManager();
        for (const ip of data.blockedIps)
            rm.blockIp(ip);
        for (const app of data.blockedApps)
            rm.blockApp(app);
        for (const domain of data.blockedDomains)
            rm.blockDomain(domain);
        for (const port of data.blockedPorts)
            rm.blockPort(port);
        return rm;
    }
}
exports.RuleManager = RuleManager;
