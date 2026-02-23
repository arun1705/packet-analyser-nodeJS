// ============================================================================
// types.ts — Enums, interfaces, and helpers shared across the engine
// ============================================================================

// Application classification — mirrors C++ AppType enum exactly
export enum AppType {
  UNKNOWN = 0,
  HTTP,
  HTTPS,
  DNS,
  TLS,
  QUIC,
  GOOGLE,
  FACEBOOK,
  YOUTUBE,
  TWITTER,
  INSTAGRAM,
  NETFLIX,
  AMAZON,
  MICROSOFT,
  APPLE,
  WHATSAPP,
  TELEGRAM,
  TIKTOK,
  SPOTIFY,
  ZOOM,
  DISCORD,
  GITHUB,
  CLOUDFLARE,
}

export enum ConnectionState {
  NEW = 'NEW',
  ESTABLISHED = 'ESTABLISHED',
  CLASSIFIED = 'CLASSIFIED',
  BLOCKED = 'BLOCKED',
  CLOSED = 'CLOSED',
}

// Five-tuple uniquely identifies a network flow
export interface FiveTuple {
  srcIp: number;    // uint32, network-byte-order stored as JS number
  dstIp: number;    // uint32
  srcPort: number;  // uint16
  dstPort: number;  // uint16
  protocol: number; // 6 = TCP, 17 = UDP
}

// Per-flow state maintained inside each worker thread
export interface FlowEntry {
  tuple: FiveTuple;
  state: ConnectionState;
  appType: AppType;
  sni: string;
  packetsIn: number;
  bytesIn: number;
  firstSeen: number;  // Date.now()
  lastSeen: number;
  synSeen: boolean;
  synAckSeen: boolean;
  finSeen: boolean;
}

// Raw packet read from PCAP file
export interface RawPacket {
  tsSec: number;
  tsUsec: number;
  inclLen: number;
  origLen: number;
  data: Buffer;
}

// Parsed layer-2/3/4 header fields
export interface ParsedPacket {
  tsSec: number;
  tsUsec: number;
  etherType: number;
  hasIp: boolean;
  srcIp: number;
  dstIp: number;
  protocol: number;
  ttl: number;
  hasTcp: boolean;
  hasUdp: boolean;
  srcPort: number;
  dstPort: number;
  tcpFlags: number;
  payloadOffset: number;  // byte offset in the original RawPacket.data buffer
  payloadLength: number;
}

// Engine-level statistics accumulated in the main thread
export interface DPIStats {
  totalPackets: number;
  totalBytes: number;
  forwardedPackets: number;
  droppedPackets: number;
  tcpPackets: number;
  udpPackets: number;
  appCounts: Map<AppType, number>;
  detectedSNIs: Map<string, AppType>;
}

// ─── Worker ↔ Main thread message types ────────────────────────────────────

export interface PacketMessage {
  type: 'packet';
  id: number;
  srcIp: number;
  dstIp: number;
  srcPort: number;
  dstPort: number;
  protocol: number;
  tcpFlags: number;
  payloadOffset: number;
  payloadLength: number;
  data: ArrayBuffer;  // transferred (zero-copy) to worker
}

export interface ResultMessage {
  type: 'result';
  id: number;
  forward: boolean;
  appType: AppType;
  sni: string;
}

export interface RuleUpdateMessage {
  type: 'rule';
  action:
    | 'blockIp' | 'unblockIp'
    | 'blockApp' | 'unblockApp'
    | 'blockDomain' | 'unblockDomain'
    | 'blockPort' | 'unblockPort';
  value: number | string;
}

export interface ShutdownMessage {
  type: 'shutdown';
}

export type WorkerInMessage = PacketMessage | RuleUpdateMessage | ShutdownMessage;

// ─── Helper functions ────────────────────────────────────────────────────────

/** Convert a uint32 big-endian IP to dotted-decimal string. */
export function ipToString(ip: number): string {
  return [
    (ip >>> 24) & 0xff,
    (ip >>> 16) & 0xff,
    (ip >>> 8)  & 0xff,
    ip          & 0xff,
  ].join('.');
}

/** Parse a dotted-decimal IP string to a uint32 (big-endian). */
export function parseIpString(ip: string): number {
  const parts = ip.split('.').map(Number);
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

/** Consistent hash of a five-tuple — matches the C++ FiveTupleHash logic. */
export function fiveTupleHash(t: FiveTuple): number {
  const GOLDEN = 0x9e3779b9;
  let h = 0;
  const mix = (v: number) => {
    h = ((h ^ v) + GOLDEN + (h << 6) + (h >>> 2)) >>> 0;
  };
  mix(t.srcIp >>> 0);
  mix(t.dstIp >>> 0);
  mix(t.srcPort);
  mix(t.dstPort);
  mix(t.protocol);
  return h;
}

/** Canonical string key for a five-tuple (used as Map key in flow tables). */
export function fiveTupleKey(t: FiveTuple): string {
  return `${t.srcIp}:${t.srcPort}-${t.dstIp}:${t.dstPort}:${t.protocol}`;
}

export function appTypeToString(app: AppType): string {
  const names: Record<number, string> = {
    [AppType.UNKNOWN]:    'Unknown',
    [AppType.HTTP]:       'HTTP',
    [AppType.HTTPS]:      'HTTPS',
    [AppType.DNS]:        'DNS',
    [AppType.TLS]:        'TLS',
    [AppType.QUIC]:       'QUIC',
    [AppType.GOOGLE]:     'Google',
    [AppType.FACEBOOK]:   'Facebook',
    [AppType.YOUTUBE]:    'YouTube',
    [AppType.TWITTER]:    'Twitter/X',
    [AppType.INSTAGRAM]:  'Instagram',
    [AppType.NETFLIX]:    'Netflix',
    [AppType.AMAZON]:     'Amazon',
    [AppType.MICROSOFT]:  'Microsoft',
    [AppType.APPLE]:      'Apple',
    [AppType.WHATSAPP]:   'WhatsApp',
    [AppType.TELEGRAM]:   'Telegram',
    [AppType.TIKTOK]:     'TikTok',
    [AppType.SPOTIFY]:    'Spotify',
    [AppType.ZOOM]:       'Zoom',
    [AppType.DISCORD]:    'Discord',
    [AppType.GITHUB]:     'GitHub',
    [AppType.CLOUDFLARE]: 'Cloudflare',
  };
  return names[app] ?? 'Unknown';
}

/** Case-insensitive lookup by display name. */
export function appTypeFromString(name: string): AppType | null {
  const lower = name.toLowerCase();
  for (let i = 0; i <= AppType.CLOUDFLARE; i++) {
    if (appTypeToString(i as AppType).toLowerCase() === lower) {
      return i as AppType;
    }
  }
  return null;
}

/** Map an SNI / HTTP Host header to the corresponding AppType. */
export function sniToAppType(sni: string): AppType {
  if (!sni) return AppType.UNKNOWN;
  const s = sni.toLowerCase();

  // YouTube before Google (youtube is owned by google but more specific)
  if (s.includes('youtube') || s.includes('ytimg') || s.includes('youtu.be') || s.includes('yt3.ggpht')) {
    return AppType.YOUTUBE;
  }
  if (s.includes('google') || s.includes('gstatic') || s.includes('googleapis') || s.includes('ggpht') || s.includes('gvt1')) {
    return AppType.GOOGLE;
  }
  if (s.includes('instagram') || s.includes('cdninstagram')) return AppType.INSTAGRAM;
  if (s.includes('whatsapp') || s.includes('wa.me'))          return AppType.WHATSAPP;
  if (s.includes('facebook') || s.includes('fbcdn') || s.includes('fb.com') || s.includes('fbsbx') || s.includes('meta.com')) {
    return AppType.FACEBOOK;
  }
  if (s.includes('twitter') || s.includes('twimg') || s.includes('x.com') || s.includes('t.co')) return AppType.TWITTER;
  if (s.includes('netflix') || s.includes('nflxvideo') || s.includes('nflximg'))                  return AppType.NETFLIX;
  if (s.includes('amazon') || s.includes('amazonaws') || s.includes('cloudfront') || s.includes('aws')) return AppType.AMAZON;
  if (s.includes('microsoft') || s.includes('msn.com') || s.includes('office') || s.includes('azure') || s.includes('live.com') || s.includes('outlook') || s.includes('bing')) {
    return AppType.MICROSOFT;
  }
  if (s.includes('apple') || s.includes('icloud') || s.includes('mzstatic') || s.includes('itunes')) return AppType.APPLE;
  if (s.includes('telegram') || s.includes('t.me'))            return AppType.TELEGRAM;
  if (s.includes('tiktok') || s.includes('tiktokcdn') || s.includes('musical.ly') || s.includes('bytedance')) return AppType.TIKTOK;
  if (s.includes('spotify') || s.includes('scdn.co'))          return AppType.SPOTIFY;
  if (s.includes('zoom'))                                       return AppType.ZOOM;
  if (s.includes('discord') || s.includes('discordapp'))        return AppType.DISCORD;
  if (s.includes('github') || s.includes('githubusercontent'))  return AppType.GITHUB;
  if (s.includes('cloudflare') || s.includes('cf-'))           return AppType.CLOUDFLARE;

  // SNI present but domain not recognised → mark as generic HTTPS
  return AppType.HTTPS;
}

export function createFlowEntry(tuple: FiveTuple): FlowEntry {
  const now = Date.now();
  return {
    tuple,
    state: ConnectionState.NEW,
    appType: AppType.UNKNOWN,
    sni: '',
    packetsIn: 0,
    bytesIn: 0,
    firstSeen: now,
    lastSeen: now,
    synSeen: false,
    synAckSeen: false,
    finSeen: false,
  };
}
