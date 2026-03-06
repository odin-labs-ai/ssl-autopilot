#!/usr/bin/env node
import { loadConfig, getDomain, addDomain } from './config.js';
import { createDnsProvider } from './dns/index.js';
import { createInstaller } from './installers/index.js';
import { obtainCertificate } from './acme/client.js';
import fs from 'fs';
import path from 'path';
import { getConfigDir } from './config.js';

const args = process.argv.slice(2);
const command = args[0];

function usage() {
    console.log(`
ssl-autopilot - AI-driven SSL certificate automation

Usage:
  ssl-autopilot <command> [options]

Commands:
  renew <domain> [--force]     Renew certificate for a domain
  renew-all [--force]          Renew all configured domains due for renewal
  status <domain>              Check certificate status
  list                         List configured domains
  configure                    Interactive domain setup (via MCP tools)

Options:
  --force                      Force renewal even if cert is not near expiry

Environment:
  SSL_AUTOPILOT_CONFIG         Path to config file (default: ~/.ssl-autopilot/config.json)

Examples:
  ssl-autopilot renew example.com
  ssl-autopilot renew-all
  ssl-autopilot status example.com
  ssl-autopilot list

For AI agent integration, use as MCP server:
  Add to claude_desktop_config.json or .claude/settings.json:
  {
    "mcpServers": {
      "ssl-autopilot": {
        "command": "npx",
        "args": ["ssl-autopilot"]
      }
    }
  }
`);
}

async function renewDomain(domain: string, force: boolean) {
    const cfg = getDomain(domain);
    if (!cfg) {
        console.error(`Domain '${domain}' not configured.`);
        process.exit(1);
    }

    const log = (msg: string) => console.log(`[${new Date().toISOString()}] ${msg}`);
    const installer = createInstaller(cfg.installer);
    const renewBefore = cfg.renewBeforeDays ?? 30;

    // Check if renewal needed
    if (!force && installer.checkCurrent) {
        const current = await installer.checkCurrent(domain);
        if (current && current.daysRemaining > renewBefore) {
            log(`Certificate valid for ${current.daysRemaining} days (threshold: ${renewBefore}). Skipping.`);
            return;
        }
    }

    // Obtain certificate
    const dnsProvider = createDnsProvider(cfg.dns);
    const config = loadConfig();
    log(`Starting renewal for ${domain}`);
    const files = await obtainCertificate(cfg, dnsProvider, {
        environment: config.acmeEnvironment || 'production',
        log,
    });

    // Backup
    const backupDir = path.join(getConfigDir(), 'backups', domain, new Date().toISOString().replace(/[:.]/g, '-'));
    fs.mkdirSync(backupDir, { recursive: true });
    fs.writeFileSync(path.join(backupDir, 'privkey.pem'), files.key);
    fs.writeFileSync(path.join(backupDir, 'cert.pem'), files.cert);
    fs.writeFileSync(path.join(backupDir, 'fullchain.pem'), files.fullchain);
    fs.writeFileSync(path.join(backupDir, 'chain.pem'), files.cabundle);
    log(`Backup: ${backupDir}`);

    // Install
    log('Installing...');
    const result = await installer.install(domain, files);
    log(`${result.success ? 'SUCCESS' : 'FAILED'}: ${result.message}`);

    if (!result.success) process.exit(1);
}

async function main() {
    if (!command || command === '--help' || command === '-h') {
        usage();
        return;
    }

    switch (command) {
        case 'renew': {
            const domain = args[1];
            if (!domain) { console.error('Usage: ssl-autopilot renew <domain>'); process.exit(1); }
            await renewDomain(domain, args.includes('--force'));
            break;
        }

        case 'renew-all': {
            const config = loadConfig();
            if (!config.domains.length) { console.log('No domains configured.'); return; }
            const force = args.includes('--force');
            for (const d of config.domains) {
                try {
                    await renewDomain(d.domain, force);
                } catch (e) {
                    console.error(`Failed to renew ${d.domain}: ${e instanceof Error ? e.message : String(e)}`);
                }
            }
            break;
        }

        case 'status': {
            const domain = args[1];
            if (!domain) { console.error('Usage: ssl-autopilot status <domain>'); process.exit(1); }
            const cfg = getDomain(domain);
            if (cfg) {
                const installer = createInstaller(cfg.installer);
                if (installer.checkCurrent) {
                    const info = await installer.checkCurrent(domain);
                    if (info) {
                        console.log(`Domain:    ${info.domain}`);
                        console.log(`Issuer:    ${info.issuer}`);
                        console.log(`Valid:     ${info.notBefore.toISOString()} → ${info.notAfter.toISOString()}`);
                        console.log(`Remaining: ${info.daysRemaining} days`);
                        console.log(`SANs:      ${info.altNames.join(', ')}`);
                        return;
                    }
                }
            }
            console.log(`No certificate info available for ${domain}`);
            break;
        }

        case 'list': {
            const config = loadConfig();
            if (!config.domains.length) { console.log('No domains configured.'); return; }
            for (const d of config.domains) {
                console.log(`${d.domain}${d.altNames?.length ? ` (+${d.altNames.join(', ')})` : ''}`);
                console.log(`  DNS: ${d.dns.provider} | Installer: ${d.installer.type} | Renew < ${d.renewBeforeDays ?? 30}d`);
            }
            break;
        }

        default:
            console.error(`Unknown command: ${command}`);
            usage();
            process.exit(1);
    }
}

main().catch(e => { console.error(`Error: ${e.message}`); process.exit(1); });
