// ============================================================================
// rules.ts — IP / App / Domain / Port blocking rule manager
// ============================================================================

import { AppType, appTypeToString, parseIpString } from './types';

export interface BlockReason {
  type: 'ip' | 'app' | 'domain' | 'port';
  detail: string;
}

/** Serialisable snapshot of all rules — passed via workerData at worker creation. */
export interface RulesData {
  blockedIps:     number[];
  blockedApps:    number[];   // AppType numeric values
  blockedDomains: string[];
  blockedPorts:   number[];
}

export class RuleManager {
  private blockedIps     = new Set<number>();
  private blockedApps    = new Set<AppType>();
  private blockedDomains = new Set<string>();
  private blockedPorts   = new Set<number>();

  // ── IP ────────────────────────────────────────────────────────────────────

  blockIp(ip: number | string): void {
    this.blockedIps.add(typeof ip === 'string' ? parseIpString(ip) : ip >>> 0);
  }

  unblockIp(ip: number | string): void {
    this.blockedIps.delete(typeof ip === 'string' ? parseIpString(ip) : ip >>> 0);
  }

  isIpBlocked(ip: number): boolean {
    return this.blockedIps.has(ip >>> 0);
  }

  // ── Application ──────────────────────────────────────────────────────────

  blockApp(app: AppType): void    { this.blockedApps.add(app); }
  unblockApp(app: AppType): void  { this.blockedApps.delete(app); }
  isAppBlocked(app: AppType): boolean { return this.blockedApps.has(app); }

  // ── Domain ───────────────────────────────────────────────────────────────

  blockDomain(domain: string): void {
    this.blockedDomains.add(domain.toLowerCase());
  }

  unblockDomain(domain: string): void {
    this.blockedDomains.delete(domain.toLowerCase());
  }

  /** Substring match — a rule of 'facebook' blocks any SNI containing 'facebook'. */
  isDomainBlocked(domain: string): boolean {
    if (!domain) return false;
    const d = domain.toLowerCase();
    for (const rule of this.blockedDomains) {
      if (d.includes(rule) || rule.includes(d)) return true;
    }
    return false;
  }

  // ── Port ─────────────────────────────────────────────────────────────────

  blockPort(port: number): void   { this.blockedPorts.add(port); }
  unblockPort(port: number): void { this.blockedPorts.delete(port); }
  isPortBlocked(port: number): boolean { return this.blockedPorts.has(port); }

  // ── Combined check ───────────────────────────────────────────────────────

  /**
   * Check whether a packet/flow matches any blocking rule.
   * Returns the first matching reason, or null if allowed.
   */
  shouldBlock(
    srcIp:   number,
    dstPort: number,
    appType: AppType,
    domain:  string,
  ): BlockReason | null {
    if (this.isIpBlocked(srcIp)) {
      return { type: 'ip',     detail: srcIp.toString() };
    }
    if (this.isPortBlocked(dstPort)) {
      return { type: 'port',   detail: dstPort.toString() };
    }
    if (this.isAppBlocked(appType)) {
      return { type: 'app',    detail: appTypeToString(appType) };
    }
    if (domain && this.isDomainBlocked(domain)) {
      return { type: 'domain', detail: domain };
    }
    return null;
  }

  // ── Statistics / serialisation ────────────────────────────────────────────

  getStats() {
    return {
      blockedIps:     this.blockedIps.size,
      blockedApps:    this.blockedApps.size,
      blockedDomains: this.blockedDomains.size,
      blockedPorts:   this.blockedPorts.size,
    };
  }

  /** Serialise to a plain object safe to pass via workerData. */
  toData(): RulesData {
    return {
      blockedIps:     [...this.blockedIps],
      blockedApps:    [...this.blockedApps],
      blockedDomains: [...this.blockedDomains],
      blockedPorts:   [...this.blockedPorts],
    };
  }

  /** Reconstruct a RuleManager from a plain RulesData snapshot. */
  static fromData(data: RulesData): RuleManager {
    const rm = new RuleManager();
    for (const ip     of data.blockedIps)     rm.blockIp(ip);
    for (const app    of data.blockedApps)     rm.blockApp(app as AppType);
    for (const domain of data.blockedDomains)  rm.blockDomain(domain);
    for (const port   of data.blockedPorts)    rm.blockPort(port);
    return rm;
  }
}
