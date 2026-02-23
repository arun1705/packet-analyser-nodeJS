"use strict";
// ============================================================================
// main.ts — CLI entry point
//
// Usage:
//   ts-node src/main.ts <input.pcap> <output.pcap> [options]
//   node   dist/main.js <input.pcap> <output.pcap> [options]
//
// Options:
//   --block-ip   <ip>      Block source IP address
//   --block-app  <app>     Block application by name (YouTube, Netflix, …)
//   --block-domain <dom>   Block domain (substring match)
//   --block-port  <port>   Block destination port
//   --lbs <n>              Number of load-balancer groups (default: 2)
//   --fps <n>              Fast-path workers per LB (default: 2)
//   --verbose              Enable verbose logging
// ============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
const dpi_engine_1 = require("./dpi_engine");
const types_1 = require("./types");
function printUsage() {
    console.error('');
    console.error('Usage: ts-node src/main.ts <input.pcap> <output.pcap> [options]');
    console.error('');
    console.error('Options:');
    console.error('  --block-ip   <ip>       Block source IP address');
    console.error('  --block-app  <app>      Block application (YouTube, Facebook, Netflix, …)');
    console.error('  --block-domain <domain> Block domain (substring match on SNI / Host)');
    console.error('  --block-port <port>     Block destination port');
    console.error('  --lbs <n>               Number of load balancers (default: 2)');
    console.error('  --fps <n>               FPs per LB (default: 2)');
    console.error('  --verbose               Verbose output');
    console.error('');
    console.error('Examples:');
    console.error('  ts-node src/main.ts capture.pcap out.pcap --block-app YouTube');
    console.error('  ts-node src/main.ts capture.pcap out.pcap --block-ip 192.168.1.100');
    console.error('  ts-node src/main.ts capture.pcap out.pcap --block-domain facebook --lbs 2 --fps 2');
    console.error('');
}
async function main() {
    const args = process.argv.slice(2);
    if (args.length < 2 || args[0] === '--help' || args[0] === '-h') {
        printUsage();
        process.exit(args.length < 2 ? 1 : 0);
    }
    const inputFile = args[0];
    const outputFile = args[1];
    // Mutable config — values can be overridden by CLI flags
    const config = {
        numLbs: 2,
        fpsPerLb: 2,
        verbose: false,
    };
    const engine = new dpi_engine_1.DPIEngine(config);
    const rm = engine.getRuleManager();
    // Parse optional flags (everything after the two positional arguments)
    for (let i = 2; i < args.length; i++) {
        const flag = args[i];
        switch (flag) {
            case '--block-ip': {
                const ip = args[++i];
                if (!ip) {
                    console.error('[Main] --block-ip requires an argument');
                    process.exit(1);
                }
                rm.blockIp((0, types_1.parseIpString)(ip));
                console.log(`[Main] Blocking IP: ${ip}`);
                break;
            }
            case '--block-app': {
                const appName = args[++i];
                if (!appName) {
                    console.error('[Main] --block-app requires an argument');
                    process.exit(1);
                }
                const appType = (0, types_1.appTypeFromString)(appName);
                if (appType === null) {
                    console.error(`[Main] Unknown application name: "${appName}"`);
                    console.error('[Main] Known apps: YouTube, Google, Facebook, Instagram, WhatsApp, Twitter/X,');
                    console.error('                   Netflix, Amazon, Microsoft, Apple, Telegram, TikTok,');
                    console.error('                   Spotify, Zoom, Discord, GitHub, Cloudflare, HTTP, HTTPS, DNS');
                    process.exit(1);
                }
                rm.blockApp(appType);
                console.log(`[Main] Blocking app: ${appName}`);
                break;
            }
            case '--block-domain': {
                const domain = args[++i];
                if (!domain) {
                    console.error('[Main] --block-domain requires an argument');
                    process.exit(1);
                }
                rm.blockDomain(domain);
                console.log(`[Main] Blocking domain: ${domain}`);
                break;
            }
            case '--block-port': {
                const port = parseInt(args[++i], 10);
                if (isNaN(port) || port < 1 || port > 65535) {
                    console.error('[Main] --block-port requires a valid port number (1-65535)');
                    process.exit(1);
                }
                rm.blockPort(port);
                console.log(`[Main] Blocking port: ${port}`);
                break;
            }
            case '--lbs': {
                const n = parseInt(args[++i], 10);
                if (isNaN(n) || n < 1) {
                    console.error('[Main] --lbs requires a positive integer');
                    process.exit(1);
                }
                config.numLbs = n;
                break;
            }
            case '--fps': {
                const n = parseInt(args[++i], 10);
                if (isNaN(n) || n < 1) {
                    console.error('[Main] --fps requires a positive integer');
                    process.exit(1);
                }
                config.fpsPerLb = n;
                break;
            }
            case '--verbose':
                config.verbose = true;
                break;
            default:
                console.error(`[Main] Unknown option: ${flag}`);
                printUsage();
                process.exit(1);
        }
    }
    try {
        await engine.processFile(inputFile, outputFile);
    }
    catch (err) {
        console.error('[Main] Fatal error:', err instanceof Error ? err.message : err);
        process.exit(1);
    }
}
main();
