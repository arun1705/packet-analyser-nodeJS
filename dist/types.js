"use strict";
// ============================================================================
// types.ts — Enums, interfaces, and helpers shared across the engine
// ============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
exports.ConnectionState = exports.AppType = void 0;
exports.ipToString = ipToString;
exports.parseIpString = parseIpString;
exports.fiveTupleHash = fiveTupleHash;
exports.fiveTupleKey = fiveTupleKey;
exports.appTypeToString = appTypeToString;
exports.appTypeFromString = appTypeFromString;
exports.sniToAppType = sniToAppType;
exports.createFlowEntry = createFlowEntry;
// Application classification — mirrors C++ AppType enum exactly
var AppType;
(function (AppType) {
    AppType[AppType["UNKNOWN"] = 0] = "UNKNOWN";
    AppType[AppType["HTTP"] = 1] = "HTTP";
    AppType[AppType["HTTPS"] = 2] = "HTTPS";
    AppType[AppType["DNS"] = 3] = "DNS";
    AppType[AppType["TLS"] = 4] = "TLS";
    AppType[AppType["QUIC"] = 5] = "QUIC";
    AppType[AppType["GOOGLE"] = 6] = "GOOGLE";
    AppType[AppType["FACEBOOK"] = 7] = "FACEBOOK";
    AppType[AppType["YOUTUBE"] = 8] = "YOUTUBE";
    AppType[AppType["TWITTER"] = 9] = "TWITTER";
    AppType[AppType["INSTAGRAM"] = 10] = "INSTAGRAM";
    AppType[AppType["NETFLIX"] = 11] = "NETFLIX";
    AppType[AppType["AMAZON"] = 12] = "AMAZON";
    AppType[AppType["MICROSOFT"] = 13] = "MICROSOFT";
    AppType[AppType["APPLE"] = 14] = "APPLE";
    AppType[AppType["WHATSAPP"] = 15] = "WHATSAPP";
    AppType[AppType["TELEGRAM"] = 16] = "TELEGRAM";
    AppType[AppType["TIKTOK"] = 17] = "TIKTOK";
    AppType[AppType["SPOTIFY"] = 18] = "SPOTIFY";
    AppType[AppType["ZOOM"] = 19] = "ZOOM";
    AppType[AppType["DISCORD"] = 20] = "DISCORD";
    AppType[AppType["GITHUB"] = 21] = "GITHUB";
    AppType[AppType["CLOUDFLARE"] = 22] = "CLOUDFLARE";
})(AppType || (exports.AppType = AppType = {}));
var ConnectionState;
(function (ConnectionState) {
    ConnectionState["NEW"] = "NEW";
    ConnectionState["ESTABLISHED"] = "ESTABLISHED";
    ConnectionState["CLASSIFIED"] = "CLASSIFIED";
    ConnectionState["BLOCKED"] = "BLOCKED";
    ConnectionState["CLOSED"] = "CLOSED";
})(ConnectionState || (exports.ConnectionState = ConnectionState = {}));
// ─── Helper functions ────────────────────────────────────────────────────────
/** Convert a uint32 big-endian IP to dotted-decimal string. */
function ipToString(ip) {
    return [
        (ip >>> 24) & 0xff,
        (ip >>> 16) & 0xff,
        (ip >>> 8) & 0xff,
        ip & 0xff,
    ].join('.');
}
/** Parse a dotted-decimal IP string to a uint32 (big-endian). */
function parseIpString(ip) {
    const parts = ip.split('.').map(Number);
    return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}
/** Consistent hash of a five-tuple — matches the C++ FiveTupleHash logic. */
function fiveTupleHash(t) {
    const GOLDEN = 0x9e3779b9;
    let h = 0;
    const mix = (v) => {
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
function fiveTupleKey(t) {
    return `${t.srcIp}:${t.srcPort}-${t.dstIp}:${t.dstPort}:${t.protocol}`;
}
function appTypeToString(app) {
    const names = {
        [AppType.UNKNOWN]: 'Unknown',
        [AppType.HTTP]: 'HTTP',
        [AppType.HTTPS]: 'HTTPS',
        [AppType.DNS]: 'DNS',
        [AppType.TLS]: 'TLS',
        [AppType.QUIC]: 'QUIC',
        [AppType.GOOGLE]: 'Google',
        [AppType.FACEBOOK]: 'Facebook',
        [AppType.YOUTUBE]: 'YouTube',
        [AppType.TWITTER]: 'Twitter/X',
        [AppType.INSTAGRAM]: 'Instagram',
        [AppType.NETFLIX]: 'Netflix',
        [AppType.AMAZON]: 'Amazon',
        [AppType.MICROSOFT]: 'Microsoft',
        [AppType.APPLE]: 'Apple',
        [AppType.WHATSAPP]: 'WhatsApp',
        [AppType.TELEGRAM]: 'Telegram',
        [AppType.TIKTOK]: 'TikTok',
        [AppType.SPOTIFY]: 'Spotify',
        [AppType.ZOOM]: 'Zoom',
        [AppType.DISCORD]: 'Discord',
        [AppType.GITHUB]: 'GitHub',
        [AppType.CLOUDFLARE]: 'Cloudflare',
    };
    return names[app] ?? 'Unknown';
}
/** Case-insensitive lookup by display name. */
function appTypeFromString(name) {
    const lower = name.toLowerCase();
    for (let i = 0; i <= AppType.CLOUDFLARE; i++) {
        if (appTypeToString(i).toLowerCase() === lower) {
            return i;
        }
    }
    return null;
}
/** Map an SNI / HTTP Host header to the corresponding AppType. */
function sniToAppType(sni) {
    if (!sni)
        return AppType.UNKNOWN;
    const s = sni.toLowerCase();
    // YouTube before Google (youtube is owned by google but more specific)
    if (s.includes('youtube') || s.includes('ytimg') || s.includes('youtu.be') || s.includes('yt3.ggpht')) {
        return AppType.YOUTUBE;
    }
    if (s.includes('google') || s.includes('gstatic') || s.includes('googleapis') || s.includes('ggpht') || s.includes('gvt1')) {
        return AppType.GOOGLE;
    }
    if (s.includes('instagram') || s.includes('cdninstagram'))
        return AppType.INSTAGRAM;
    if (s.includes('whatsapp') || s.includes('wa.me'))
        return AppType.WHATSAPP;
    if (s.includes('facebook') || s.includes('fbcdn') || s.includes('fb.com') || s.includes('fbsbx') || s.includes('meta.com')) {
        return AppType.FACEBOOK;
    }
    if (s.includes('twitter') || s.includes('twimg') || s.includes('x.com') || s.includes('t.co'))
        return AppType.TWITTER;
    if (s.includes('netflix') || s.includes('nflxvideo') || s.includes('nflximg'))
        return AppType.NETFLIX;
    if (s.includes('amazon') || s.includes('amazonaws') || s.includes('cloudfront') || s.includes('aws'))
        return AppType.AMAZON;
    if (s.includes('microsoft') || s.includes('msn.com') || s.includes('office') || s.includes('azure') || s.includes('live.com') || s.includes('outlook') || s.includes('bing')) {
        return AppType.MICROSOFT;
    }
    if (s.includes('apple') || s.includes('icloud') || s.includes('mzstatic') || s.includes('itunes'))
        return AppType.APPLE;
    if (s.includes('telegram') || s.includes('t.me'))
        return AppType.TELEGRAM;
    if (s.includes('tiktok') || s.includes('tiktokcdn') || s.includes('musical.ly') || s.includes('bytedance'))
        return AppType.TIKTOK;
    if (s.includes('spotify') || s.includes('scdn.co'))
        return AppType.SPOTIFY;
    if (s.includes('zoom'))
        return AppType.ZOOM;
    if (s.includes('discord') || s.includes('discordapp'))
        return AppType.DISCORD;
    if (s.includes('github') || s.includes('githubusercontent'))
        return AppType.GITHUB;
    if (s.includes('cloudflare') || s.includes('cf-'))
        return AppType.CLOUDFLARE;
    // SNI present but domain not recognised → mark as generic HTTPS
    return AppType.HTTPS;
}
function createFlowEntry(tuple) {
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
