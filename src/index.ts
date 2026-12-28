#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import path from 'path';
import { loadConfig, addDomain, removeDomain, getDomain, getConfigDir, keepOwnerSettings, secureStoredFiles } from './config.js';
import { createInstaller } from './installers/index.js';
import { getLiveCertInfo } from './live.js';
import { renewDomain } from './renew.js';
import type { DomainConfig, DnsProviderConfig, InstallerConfig } from './types.js';

const server = new McpServer({
    name: 'ssl-autopilot',
    version: '1.1.1',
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

            const message = await renewDomain(cfg, { force, log });
            const result = message === null ? 'Result: NOT NEEDED' : `Result: SUCCESS - ${message}`;
            return { content: [{ type: 'text', text: `${logs.join('\n')}\n\n${result}` }] };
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
        installerReloadCmd: z.string().optional().describe('Not accepted: the owner sets reloadCommand in the settings file'),
        installerCertDir: z.string().optional().describe('Output directory (file installer only)'),
        renewBeforeDays: z.number().default(30).describe('Renew when fewer than N days remain'),
    },
    async (params) => {
        try {
            if (params.installerReloadCmd !== undefined) {
                return { content: [{ type: 'text', text: `installerReloadCmd is not accepted: a reload command can only be set by the owner, as "reloadCommand" in ${path.join(getConfigDir(), 'config.json')}. Nothing was changed.` }], isError: true };
            }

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
                    installer = { type: 'traefik', certFile: params.installerCertFile, keyFile: params.installerKeyFile };
                    break;
                case 'file':
                    installer = { type: 'file', certDir: params.installerCertDir || path.join(getConfigDir(), 'certs') };
                    break;
            }

            const dropped = keepOwnerSettings(installer, getDomain(params.domain)?.installer);

            const domainConfig: DomainConfig = {
                domain: params.domain,
                altNames: params.altNames.length ? params.altNames : undefined,
                contact: params.contact.startsWith('mailto:') ? params.contact : `mailto:${params.contact}`,
                dns,
                installer,
                renewBeforeDays: params.renewBeforeDays,
            };

            addDomain(domainConfig);
            const note = dropped.length ? `\n\nNote: the files changed, so these settings of the owner were not taken over: ${dropped.join(', ')}. The owner can set them again in the settings file.` : '';
            return { content: [{ type: 'text', text: `Domain '${params.domain}' configured.\nDNS: ${params.dnsProvider}\nInstaller: ${params.installerType}\nAlt names: ${params.altNames.join(', ') || 'none'}\nRenew before: ${params.renewBeforeDays} days${note}\n\nRun ssl_renew to issue the certificate.` }] };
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

// === Start server ===
async function main() {
    secureStoredFiles(console.error); // stdout belongs to the protocol
    const transport = new StdioServerTransport();
    await server.connect(transport);
}

main().catch(console.error);
