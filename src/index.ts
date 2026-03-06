#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import { loadConfig, addDomain, removeDomain, getDomain, getConfigDir } from './config.js';
import { createDnsProvider } from './dns/index.js';
import { createInstaller } from './installers/index.js';
import { obtainCertificate } from './acme/client.js';
import type { DomainConfig, DnsProviderConfig, InstallerConfig } from './types.js';

const server = new McpServer({
    name: 'ssl-autopilot',
    version: '1.0.0',
});

// === Tool: ssl_status ===
server.tool(
    'ssl_status',
    'Check SSL certificate status for a domain. Returns expiry, issuer, SANs, and days remaining.',
    {
        domain: z.string().describe('Domain to check (e.g., example.com)'),
        source: z.enum(['live', 'config']).default('live').describe('Check live certificate via TLS or via configured installer'),
    },
    async ({ domain, source }) => {
        try {
            if (source === 'config') {
                const cfg = getDomain(domain);
                if (!cfg) return { content: [{ type: 'text', text: `Domain '${domain}' not configured. Use ssl_configure to add it.` }] };
                const installer = createInstaller(cfg.installer);
                if (!installer.checkCurrent) return { content: [{ type: 'text', text: `Installer '${installer.name}' does not support status checks.` }] };
                const info = await installer.checkCurrent(domain);
                if (!info) return { content: [{ type: 'text', text: `No certificate found for ${domain}` }] };
                return { content: [{ type: 'text', text: formatCertInfo(info) }] };
            }

            // Live check via openssl
            const info = getLiveCertInfo(domain);
            return { content: [{ type: 'text', text: info }] };
        } catch (e) {
            return { content: [{ type: 'text', text: `Error: ${e instanceof Error ? e.message : String(e)}` }], isError: true };
        }
    }
);

// === Tool: ssl_renew ===
server.tool(
    'ssl_renew',
    'Renew SSL certificate for a configured domain. Handles ACME DNS-01 challenge, waits for propagation, and installs the new cert.',
    {
        domain: z.string().describe('Domain to renew (must be configured first via ssl_configure)'),
        force: z.boolean().default(false).describe('Force renewal even if certificate is not near expiry'),
    },
    async ({ domain, force }) => {
        const logs: string[] = [];
        const log = (msg: string) => { logs.push(`[${new Date().toISOString()}] ${msg}`); };

        try {
            const cfg = getDomain(domain);
            if (!cfg) {
                return { content: [{ type: 'text', text: `Domain '${domain}' not configured. Use ssl_configure first.` }], isError: true };
            }

            const installer = createInstaller(cfg.installer);
            const renewBefore = cfg.renewBeforeDays ?? 30;

            // Check if renewal needed
            if (!force && installer.checkCurrent) {
                const current = await installer.checkCurrent(domain);
                if (current && current.daysRemaining > renewBefore) {
                    return { content: [{ type: 'text', text: `Certificate still valid for ${current.daysRemaining} days (renew threshold: ${renewBefore}). Use force=true to override.` }] };
                }
            }

            // Obtain new certificate
            const dnsProvider = createDnsProvider(cfg.dns);
            log(`Starting renewal for ${domain}`);
            const files = await obtainCertificate(cfg, dnsProvider, {
                environment: loadConfig().acmeEnvironment || 'production',
                log,
            });

            // Backup
            const backupDir = path.join(getConfigDir(), 'backups', domain, new Date().toISOString().replace(/[:.]/g, '-'));
            fs.mkdirSync(backupDir, { recursive: true });
            fs.writeFileSync(path.join(backupDir, 'privkey.pem'), files.key);
            fs.writeFileSync(path.join(backupDir, 'cert.pem'), files.cert);
            fs.writeFileSync(path.join(backupDir, 'fullchain.pem'), files.fullchain);
            fs.writeFileSync(path.join(backupDir, 'chain.pem'), files.cabundle);
            log(`Backup saved to ${backupDir}`);

            // Install
            log('Installing certificate...');
            const result = await installer.install(domain, files);
            log(`Install result: ${result.message}`);

            return { content: [{ type: 'text', text: logs.join('\n') + `\n\nResult: ${result.success ? 'SUCCESS' : 'FAILED'} - ${result.message}` }] };
        } catch (e) {
            logs.push(`ERROR: ${e instanceof Error ? e.message : String(e)}`);
            return { content: [{ type: 'text', text: logs.join('\n') }], isError: true };
        }
    }
);

// === Tool: ssl_configure ===
server.tool(
    'ssl_configure',
    'Configure a domain for automated SSL renewal. Sets up DNS provider and certificate installer.',
    {
        domain: z.string().describe('Primary domain (e.g., example.com)'),
        altNames: z.array(z.string()).default([]).describe('Subject Alternative Names (e.g., ["www.example.com"])'),
        contact: z.string().describe('Contact email for Let\'s Encrypt (e.g., mailto:admin@example.com)'),
        dnsProvider: z.enum(['godaddy', 'cloudflare', 'route53']).describe('DNS provider'),
        dnsApiKey: z.string().describe('Primary API key/token for the DNS provider'),
        dnsApiSecret: z.string().optional().describe('API secret (required for GoDaddy)'),
        dnsZoneId: z.string().optional().describe('Zone/Hosted Zone ID (optional for Cloudflare/Route53)'),
        dnsRegion: z.string().optional().describe('AWS region (Route53 only, default: us-east-1)'),
        installerType: z.enum(['cpanel', 'traefik', 'file']).describe('Where to install the certificate'),
        installerHost: z.string().optional().describe('cPanel hostname (cPanel only)'),
        installerUsername: z.string().optional().describe('cPanel username (cPanel only)'),
        installerToken: z.string().optional().describe('cPanel API token (cPanel only)'),
        installerCertFile: z.string().optional().describe('Certificate file path (Traefik only)'),
        installerKeyFile: z.string().optional().describe('Key file path (Traefik only)'),
        installerReloadCmd: z.string().optional().describe('Reload command (Traefik only)'),
        installerCertDir: z.string().optional().describe('Output directory (file installer only)'),
        renewBeforeDays: z.number().default(30).describe('Renew when fewer than N days remain'),
    },
    async (params) => {
        try {
            let dns: DnsProviderConfig;
            switch (params.dnsProvider) {
                case 'godaddy':
                    if (!params.dnsApiSecret) return { content: [{ type: 'text', text: 'GoDaddy requires dnsApiSecret' }], isError: true };
                    dns = { provider: 'godaddy', apiKey: params.dnsApiKey, apiSecret: params.dnsApiSecret };
                    break;
                case 'cloudflare':
                    dns = { provider: 'cloudflare', apiToken: params.dnsApiKey, zoneId: params.dnsZoneId };
                    break;
                case 'route53':
                    if (!params.dnsApiSecret) return { content: [{ type: 'text', text: 'Route53 requires dnsApiSecret (secret access key)' }], isError: true };
                    dns = { provider: 'route53', accessKeyId: params.dnsApiKey, secretAccessKey: params.dnsApiSecret, region: params.dnsRegion, hostedZoneId: params.dnsZoneId };
                    break;
            }

            let installer: InstallerConfig;
            switch (params.installerType) {
                case 'cpanel':
                    if (!params.installerHost || !params.installerUsername || !params.installerToken) {
                        return { content: [{ type: 'text', text: 'cPanel requires installerHost, installerUsername, and installerToken' }], isError: true };
                    }
                    installer = { type: 'cpanel', host: params.installerHost, username: params.installerUsername, apiToken: params.installerToken };
                    break;
                case 'traefik':
                    if (!params.installerCertFile || !params.installerKeyFile) {
                        return { content: [{ type: 'text', text: 'Traefik requires installerCertFile and installerKeyFile' }], isError: true };
                    }
                    installer = { type: 'traefik', certFile: params.installerCertFile, keyFile: params.installerKeyFile, reloadCommand: params.installerReloadCmd };
                    break;
                case 'file':
                    installer = { type: 'file', certDir: params.installerCertDir || path.join(getConfigDir(), 'certs') };
                    break;
            }

            const domainConfig: DomainConfig = {
                domain: params.domain,
                altNames: params.altNames.length ? params.altNames : undefined,
                contact: params.contact.startsWith('mailto:') ? params.contact : `mailto:${params.contact}`,
                dns,
                installer,
                renewBeforeDays: params.renewBeforeDays,
            };

            addDomain(domainConfig);
            return { content: [{ type: 'text', text: `Domain '${params.domain}' configured.\nDNS: ${params.dnsProvider}\nInstaller: ${params.installerType}\nAlt names: ${params.altNames.join(', ') || 'none'}\nRenew before: ${params.renewBeforeDays} days\n\nRun ssl_renew to issue the certificate.` }] };
        } catch (e) {
            return { content: [{ type: 'text', text: `Error: ${e instanceof Error ? e.message : String(e)}` }], isError: true };
        }
    }
);

// === Tool: ssl_list ===
server.tool(
    'ssl_list',
    'List all configured domains and their SSL status.',
    {},
    async () => {
        const config = loadConfig();
        if (!config.domains.length) {
            return { content: [{ type: 'text', text: 'No domains configured. Use ssl_configure to add one.' }] };
        }

        const lines = ['Configured domains:\n'];
        for (const d of config.domains) {
            lines.push(`  ${d.domain}${d.altNames?.length ? ` (+${d.altNames.join(', ')})` : ''}`);
            lines.push(`    DNS: ${d.dns.provider} | Installer: ${d.installer.type} | Renew < ${d.renewBeforeDays ?? 30}d`);

            // Try to get live status
            try {
                const info = getLiveCertInfo(d.domain);
                const daysMatch = info.match(/Days remaining:\s*(\d+)/);
                if (daysMatch) lines.push(`    Status: ${daysMatch[1]} days remaining`);
            } catch { /* skip */ }
        }

        return { content: [{ type: 'text', text: lines.join('\n') }] };
    }
);

// === Tool: ssl_remove ===
server.tool(
    'ssl_remove',
    'Remove a domain from the configuration.',
    { domain: z.string().describe('Domain to remove') },
    async ({ domain }) => {
        removeDomain(domain);
        return { content: [{ type: 'text', text: `Domain '${domain}' removed from configuration.` }] };
    }
);

// === Helpers ===
function formatCertInfo(info: { domain: string; issuer: string; notBefore: Date; notAfter: Date; daysRemaining: number; altNames: string[]; serialNumber: string }): string {
    return [
        `Domain: ${info.domain}`,
        `Issuer: ${info.issuer}`,
        `Valid: ${info.notBefore.toISOString()} → ${info.notAfter.toISOString()}`,
        `Days remaining: ${info.daysRemaining}`,
        `SANs: ${info.altNames.join(', ')}`,
        `Serial: ${info.serialNumber}`,
    ].join('\n');
}

function getLiveCertInfo(domain: string): string {
    try {
        const out = execSync(
            `echo | openssl s_client -servername ${domain} -connect ${domain}:443 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName -serial 2>&1`,
            { encoding: 'utf8', timeout: 10000 }
        );
        return out.trim() || `Could not retrieve certificate for ${domain}`;
    } catch {
        return `Could not connect to ${domain}:443`;
    }
}

// === Start server ===
async function main() {
    const transport = new StdioServerTransport();
    await server.connect(transport);
}

main().catch(console.error);
