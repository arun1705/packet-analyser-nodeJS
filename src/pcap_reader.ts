// ============================================================================
// pcap_reader.ts — Binary PCAP file reader/writer using Node.js Buffer API
// ============================================================================

import * as fs from 'fs';
import { RawPacket } from './types';

const PCAP_MAGIC_LE = 0xa1b2c3d4;  // little-endian file
const PCAP_MAGIC_BE = 0xd4c3b2a1;  // big-endian file

export interface PcapGlobalHeader {
  magicNumber:  number;
  versionMajor: number;
  versionMinor: number;
  thiszone:     number;   // signed
  sigfigs:      number;
  snaplen:      number;
  network:      number;   // data link type (1 = Ethernet)
  swapped:      boolean;  // true if file was big-endian
}

export interface PcapFile {
  globalHeader: PcapGlobalHeader;
  packets: RawPacket[];
}

// ─── Reader ─────────────────────────────────────────────────────────────────

export function readPcapFile(filename: string): PcapFile {
  const buf = fs.readFileSync(filename);

  if (buf.length < 24) {
    throw new Error(`File too small to be a valid PCAP: ${filename}`);
  }

  // Detect byte order from magic number
  const magicLE = buf.readUInt32LE(0);
  let swapped: boolean;
  if (magicLE === PCAP_MAGIC_LE) {
    swapped = false;
  } else if (magicLE === PCAP_MAGIC_BE) {
    swapped = true;
  } else {
    throw new Error(`Invalid PCAP magic number: 0x${magicLE.toString(16)} in ${filename}`);
  }

  const readU16 = (off: number) => swapped ? buf.readUInt16BE(off) : buf.readUInt16LE(off);
  const readU32 = (off: number) => swapped ? buf.readUInt32BE(off) : buf.readUInt32LE(off);
  const readI32 = (off: number) => swapped ? buf.readInt32BE(off)  : buf.readInt32LE(off);

  // Global header — 24 bytes
  const globalHeader: PcapGlobalHeader = {
    magicNumber:  readU32(0),
    versionMajor: readU16(4),
    versionMinor: readU16(6),
    thiszone:     readI32(8),
    sigfigs:      readU32(12),
    snaplen:      readU32(16),
    network:      readU32(20),
    swapped,
  };

  const packets: RawPacket[] = [];
  let offset = 24;

  while (offset + 16 <= buf.length) {
    const tsSec  = readU32(offset);
    const tsUsec = readU32(offset + 4);
    const inclLen = readU32(offset + 8);
    const origLen = readU32(offset + 12);
    offset += 16;

    if (offset + inclLen > buf.length) break;  // truncated file

    // Allocate an independent buffer for this packet so that each packet's
    // ArrayBuffer can later be transferred to a worker without detaching the
    // whole-file buffer.
    const data = Buffer.allocUnsafe(inclLen);
    buf.copy(data, 0, offset, offset + inclLen);
    offset += inclLen;

    packets.push({ tsSec, tsUsec, inclLen, origLen, data });
  }

  return { globalHeader, packets };
}

// ─── Writer ─────────────────────────────────────────────────────────────────

/** Write a collection of packets to a PCAP file (always little-endian output). */
export function writePcapFile(
  filename: string,
  globalHeader: PcapGlobalHeader,
  packets: RawPacket[],
): void {
  const totalSize = 24 + packets.reduce((sum, p) => sum + 16 + p.data.length, 0);
  const buf = Buffer.allocUnsafe(totalSize);
  let off = 0;

  // Global header
  buf.writeUInt32LE(PCAP_MAGIC_LE,            off); off += 4;
  buf.writeUInt16LE(globalHeader.versionMajor, off); off += 2;
  buf.writeUInt16LE(globalHeader.versionMinor, off); off += 2;
  buf.writeInt32LE(globalHeader.thiszone,      off); off += 4;
  buf.writeUInt32LE(globalHeader.sigfigs,      off); off += 4;
  buf.writeUInt32LE(globalHeader.snaplen,      off); off += 4;
  buf.writeUInt32LE(globalHeader.network,      off); off += 4;

  // Packet records
  for (const pkt of packets) {
    buf.writeUInt32LE(pkt.tsSec,          off); off += 4;
    buf.writeUInt32LE(pkt.tsUsec,         off); off += 4;
    buf.writeUInt32LE(pkt.data.length,    off); off += 4;
    buf.writeUInt32LE(pkt.origLen,        off); off += 4;
    pkt.data.copy(buf, off);
    off += pkt.data.length;
  }

  fs.writeFileSync(filename, buf);
}
