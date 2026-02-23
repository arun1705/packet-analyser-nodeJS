"use strict";
// ============================================================================
// pcap_reader.ts — Binary PCAP file reader/writer using Node.js Buffer API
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
exports.readPcapFile = readPcapFile;
exports.writePcapFile = writePcapFile;
const fs = __importStar(require("fs"));
const PCAP_MAGIC_LE = 0xa1b2c3d4; // little-endian file
const PCAP_MAGIC_BE = 0xd4c3b2a1; // big-endian file
// ─── Reader ─────────────────────────────────────────────────────────────────
function readPcapFile(filename) {
    const buf = fs.readFileSync(filename);
    if (buf.length < 24) {
        throw new Error(`File too small to be a valid PCAP: ${filename}`);
    }
    // Detect byte order from magic number
    const magicLE = buf.readUInt32LE(0);
    let swapped;
    if (magicLE === PCAP_MAGIC_LE) {
        swapped = false;
    }
    else if (magicLE === PCAP_MAGIC_BE) {
        swapped = true;
    }
    else {
        throw new Error(`Invalid PCAP magic number: 0x${magicLE.toString(16)} in ${filename}`);
    }
    const readU16 = (off) => swapped ? buf.readUInt16BE(off) : buf.readUInt16LE(off);
    const readU32 = (off) => swapped ? buf.readUInt32BE(off) : buf.readUInt32LE(off);
    const readI32 = (off) => swapped ? buf.readInt32BE(off) : buf.readInt32LE(off);
    // Global header — 24 bytes
    const globalHeader = {
        magicNumber: readU32(0),
        versionMajor: readU16(4),
        versionMinor: readU16(6),
        thiszone: readI32(8),
        sigfigs: readU32(12),
        snaplen: readU32(16),
        network: readU32(20),
        swapped,
    };
    const packets = [];
    let offset = 24;
    while (offset + 16 <= buf.length) {
        const tsSec = readU32(offset);
        const tsUsec = readU32(offset + 4);
        const inclLen = readU32(offset + 8);
        const origLen = readU32(offset + 12);
        offset += 16;
        if (offset + inclLen > buf.length)
            break; // truncated file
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
function writePcapFile(filename, globalHeader, packets) {
    const totalSize = 24 + packets.reduce((sum, p) => sum + 16 + p.data.length, 0);
    const buf = Buffer.allocUnsafe(totalSize);
    let off = 0;
    // Global header
    buf.writeUInt32LE(PCAP_MAGIC_LE, off);
    off += 4;
    buf.writeUInt16LE(globalHeader.versionMajor, off);
    off += 2;
    buf.writeUInt16LE(globalHeader.versionMinor, off);
    off += 2;
    buf.writeInt32LE(globalHeader.thiszone, off);
    off += 4;
    buf.writeUInt32LE(globalHeader.sigfigs, off);
    off += 4;
    buf.writeUInt32LE(globalHeader.snaplen, off);
    off += 4;
    buf.writeUInt32LE(globalHeader.network, off);
    off += 4;
    // Packet records
    for (const pkt of packets) {
        buf.writeUInt32LE(pkt.tsSec, off);
        off += 4;
        buf.writeUInt32LE(pkt.tsUsec, off);
        off += 4;
        buf.writeUInt32LE(pkt.data.length, off);
        off += 4;
        buf.writeUInt32LE(pkt.origLen, off);
        off += 4;
        pkt.data.copy(buf, off);
        off += pkt.data.length;
    }
    fs.writeFileSync(filename, buf);
}
