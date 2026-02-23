// ============================================================================
// packet_parser.ts — Ethernet / IPv4 / TCP / UDP header parser
// ============================================================================

import { RawPacket, ParsedPacket } from './types';

// EtherType constants
const ETHER_TYPE_IPv4 = 0x0800;

// IP protocol numbers
const PROTO_TCP = 6;
const PROTO_UDP = 17;

// TCP flag bits
export const TCP_FIN = 0x01;
export const TCP_SYN = 0x02;
export const TCP_RST = 0x04;
export const TCP_PSH = 0x08;
export const TCP_ACK = 0x10;
export const TCP_URG = 0x20;

/**
 * Parse a raw PCAP packet into structured header fields.
 * Returns null when the packet cannot be parsed at all, or a ParsedPacket
 * with hasIp/hasTcp/hasUdp set to false for non-IP/non-transport frames.
 */
export function parsePacket(raw: RawPacket): ParsedPacket | null {
  const buf = raw.data;

  const result: ParsedPacket = {
    tsSec:         raw.tsSec,
    tsUsec:        raw.tsUsec,
    etherType:     0,
    hasIp:         false,
    srcIp:         0,
    dstIp:         0,
    protocol:      0,
    ttl:           0,
    hasTcp:        false,
    hasUdp:        false,
    srcPort:       0,
    dstPort:       0,
    tcpFlags:      0,
    payloadOffset: 0,
    payloadLength: 0,
  };

  // ── Ethernet header (14 bytes) ───────────────────────────────────────────
  if (buf.length < 14) return null;

  result.etherType = buf.readUInt16BE(12);
  let offset = 14;

  if (result.etherType !== ETHER_TYPE_IPv4) {
    // Not IPv4 — return partial result (useful for filtering)
    return result;
  }

  // ── IPv4 header (minimum 20 bytes) ──────────────────────────────────────
  if (buf.length < offset + 20) return result;

  const versionIhl = buf[offset];
  const version = (versionIhl >> 4) & 0x0f;
  if (version !== 4) return result;  // not IPv4

  const ihl = (versionIhl & 0x0f) * 4;
  if (ihl < 20 || buf.length < offset + ihl) return result;

  result.hasIp    = true;
  result.ttl      = buf[offset + 8];
  result.protocol = buf[offset + 9];
  result.srcIp    = buf.readUInt32BE(offset + 12);
  result.dstIp    = buf.readUInt32BE(offset + 16);

  offset += ihl;

  // ── Transport layer ──────────────────────────────────────────────────────
  if (result.protocol === PROTO_TCP) {
    if (buf.length < offset + 20) return result;  // truncated TCP header

    result.hasTcp    = true;
    result.srcPort   = buf.readUInt16BE(offset);
    result.dstPort   = buf.readUInt16BE(offset + 2);
    result.tcpFlags  = buf[offset + 13];

    const dataOffset = ((buf[offset + 12] >> 4) & 0x0f) * 4;
    const tcpHdrLen  = Math.max(dataOffset, 20);

    result.payloadOffset = offset + tcpHdrLen;
    result.payloadLength = Math.max(buf.length - result.payloadOffset, 0);

  } else if (result.protocol === PROTO_UDP) {
    if (buf.length < offset + 8) return result;  // truncated UDP header

    result.hasUdp  = true;
    result.srcPort = buf.readUInt16BE(offset);
    result.dstPort = buf.readUInt16BE(offset + 2);

    result.payloadOffset = offset + 8;
    result.payloadLength = Math.max(buf.length - result.payloadOffset, 0);
  }

  return result;
}

/** Format a uint32 IP (big-endian) as dotted-decimal. */
export function ipToString(ip: number): string {
  return [
    (ip >>> 24) & 0xff,
    (ip >>> 16) & 0xff,
    (ip >>>  8) & 0xff,
    ip          & 0xff,
  ].join('.');
}

/** Format TCP flags byte as a compact string, e.g. "SYN ACK". */
export function tcpFlagsToString(flags: number): string {
  const parts: string[] = [];
  if (flags & TCP_FIN) parts.push('FIN');
  if (flags & TCP_SYN) parts.push('SYN');
  if (flags & TCP_RST) parts.push('RST');
  if (flags & TCP_PSH) parts.push('PSH');
  if (flags & TCP_ACK) parts.push('ACK');
  if (flags & TCP_URG) parts.push('URG');
  return parts.join(' ') || 'NONE';
}
