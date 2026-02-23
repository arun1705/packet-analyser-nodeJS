"use strict";
// ============================================================================
// sni_extractor.ts — TLS SNI / HTTP Host / DNS query extractors
//
// All functions operate on a Buffer with explicit (offset, length) bounds so
// that the same Buffer can hold the full packet while we inspect a sub-region.
// ============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
exports.extractSNI = extractSNI;
exports.extractHTTPHost = extractHTTPHost;
exports.extractDNSQuery = extractDNSQuery;
exports.extractQUICSNI = extractQUICSNI;
// ── TLS SNI ──────────────────────────────────────────────────────────────────
/**
 * Extract the Server Name Indication from a TLS ClientHello.
 *
 * @param buf    Buffer containing the full packet data.
 * @param offset Byte offset where the TCP payload (TLS record) starts.
 * @param length Number of bytes available from offset.
 * @returns SNI hostname string, or null if not a ClientHello / SNI not present.
 */
function extractSNI(buf, offset, length) {
    const end = offset + length;
    // TLS Record header — 5 bytes minimum
    if (length < 9)
        return null;
    // Content Type: Handshake (0x16)
    if (buf[offset] !== 0x16)
        return null;
    // TLS version: 0x0300..0x0304  (SSL3 → TLS1.3)
    const version = buf.readUInt16BE(offset + 1);
    if (version < 0x0300 || version > 0x0304)
        return null;
    // Record length sanity check
    const recordLen = buf.readUInt16BE(offset + 3);
    if (recordLen > length - 5)
        return null;
    // Handshake type: ClientHello (0x01)
    if (buf[offset + 5] !== 0x01)
        return null;
    // Skip: TLS record header (5) + handshake type (1) + handshake length (3)
    //       + ClientHello version (2) + random (32)
    let pos = offset + 5 + 4 + 2 + 32;
    if (pos >= end)
        return null;
    // Session ID
    const sessionIdLen = buf[pos];
    pos += 1 + sessionIdLen;
    if (pos + 2 > end)
        return null;
    // Cipher suites
    const cipherSuitesLen = buf.readUInt16BE(pos);
    pos += 2 + cipherSuitesLen;
    if (pos >= end)
        return null;
    // Compression methods
    const compMethodsLen = buf[pos];
    pos += 1 + compMethodsLen;
    if (pos + 2 > end)
        return null;
    // Extensions block
    const extensionsLen = buf.readUInt16BE(pos);
    pos += 2;
    const extensionsEnd = Math.min(pos + extensionsLen, end);
    // Walk extensions looking for SNI (type 0x0000)
    while (pos + 4 <= extensionsEnd) {
        const extType = buf.readUInt16BE(pos);
        const extLen = buf.readUInt16BE(pos + 2);
        pos += 4;
        if (pos + extLen > extensionsEnd)
            break;
        if (extType === 0x0000 && extLen >= 5) {
            // SNI list: list_len(2) + name_type(1) + name_len(2) + name(n)
            const sniListLen = buf.readUInt16BE(pos);
            if (sniListLen < 3)
                break;
            const nameType = buf[pos + 2];
            if (nameType !== 0x00)
                break; // only hostname type
            const nameLen = buf.readUInt16BE(pos + 3);
            if (nameLen > extLen - 5)
                break;
            return buf.toString('ascii', pos + 5, pos + 5 + nameLen);
        }
        pos += extLen;
    }
    return null;
}
// ── HTTP Host header ─────────────────────────────────────────────────────────
/**
 * Extract the Host header value from an HTTP/1.x request.
 *
 * @param buf    Buffer containing the full packet data.
 * @param offset Byte offset where the TCP payload starts.
 * @param length Number of bytes available from offset.
 */
function extractHTTPHost(buf, offset, length) {
    if (length < 4)
        return null;
    // Quick check: first 4 bytes must be an HTTP method prefix
    const prefix = buf.toString('ascii', offset, offset + 4);
    const httpMethods = ['GET ', 'POST', 'PUT ', 'HEAD', 'DELE', 'PATC', 'OPTI', 'TRAC', 'CONN'];
    if (!httpMethods.some(m => prefix.startsWith(m.slice(0, 4))))
        return null;
    // Scan up to 4 KiB for the Host header (case-insensitive)
    const searchLen = Math.min(length, 4096);
    const text = buf.toString('latin1', offset, offset + searchLen);
    const match = text.match(/[Hh][Oo][Ss][Tt]:\s*([^\r\n:]+)/);
    if (match && match[1]) {
        return match[1].trim();
    }
    return null;
}
// ── DNS query ────────────────────────────────────────────────────────────────
/**
 * Extract the first question's QNAME from a DNS query message.
 *
 * @param buf    Buffer containing the full packet data.
 * @param offset Byte offset where the UDP payload (DNS message) starts.
 * @param length Number of bytes available from offset.
 */
function extractDNSQuery(buf, offset, length) {
    // DNS header is 12 bytes minimum
    if (length < 12)
        return null;
    // QR bit (bit 7 of byte 2) must be 0 for a query
    if (buf[offset + 2] & 0x80)
        return null;
    // QDCOUNT must be ≥ 1
    const qdcount = buf.readUInt16BE(offset + 4);
    if (qdcount === 0)
        return null;
    // Walk the QNAME labels starting at byte 12
    let pos = offset + 12;
    const labels = [];
    while (pos < offset + length) {
        const labelLen = buf[pos];
        if (labelLen === 0)
            break; // root label — end of QNAME
        if (labelLen > 63)
            break; // compression pointer or malformed
        pos++;
        if (pos + labelLen > offset + length)
            break;
        labels.push(buf.toString('ascii', pos, pos + labelLen));
        pos += labelLen;
    }
    return labels.length > 0 ? labels.join('.') : null;
}
// ── QUIC (best-effort) ───────────────────────────────────────────────────────
/**
 * Attempt to extract an SNI from a QUIC Initial packet.
 * QUIC embeds a TLS ClientHello in CRYPTO frames; this does a best-effort
 * search for the handshake type byte and delegates to extractSNI.
 */
function extractQUICSNI(buf, offset, length) {
    if (length < 5)
        return null;
    // Long header form: first byte must have bit 7 set
    if ((buf[offset] & 0x80) === 0)
        return null;
    // Search for TLS ClientHello handshake type (0x01) inside the QUIC payload
    const searchEnd = offset + Math.min(length, 2048);
    for (let i = offset + 5; i + 50 < searchEnd; i++) {
        if (buf[i] === 0x01) {
            // Try to parse a TLS record starting 5 bytes before the handshake type
            const tryOffset = Math.max(i - 5, offset);
            const sni = extractSNI(buf, tryOffset, length - (tryOffset - offset));
            if (sni)
                return sni;
        }
    }
    return null;
}
