import type { DnsProvider, DnsProviderConfig } from '../types.js';
import { GoDaddyDnsProvider } from './godaddy.js';
import { CloudflareDnsProvider } from './cloudflare.js';
import { Route53DnsProvider } from './route53.js';

export function createDnsProvider(config: DnsProviderConfig): DnsProvider {
    switch (config.provider) {
        case 'godaddy':
            return new GoDaddyDnsProvider(config.apiKey, config.apiSecret);
        case 'cloudflare':
            return new CloudflareDnsProvider(config.apiToken, config.zoneId);
        case 'route53':
            return new Route53DnsProvider(config.accessKeyId, config.secretAccessKey, config.region, config.hostedZoneId);
        default:
            throw new Error(`Unknown DNS provider: ${(config as { provider: string }).provider}`);
    }
}

export { GoDaddyDnsProvider } from './godaddy.js';
export { CloudflareDnsProvider } from './cloudflare.js';
export { Route53DnsProvider } from './route53.js';
