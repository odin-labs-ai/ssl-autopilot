import type { DnsProvider } from '../types.js';

export class GoDaddyDnsProvider implements DnsProvider {
    readonly name = 'godaddy';
    private auth: string;

    constructor(apiKey: string, apiSecret: string) {
        this.auth = `sso-key ${apiKey}:${apiSecret}`;
    }

    async setTxtRecord(zone: string, name: string, value: string, ttl = 600): Promise<void> {
        const resp = await fetch(
            `https://api.godaddy.com/v1/domains/${zone}/records/TXT/${name}`,
            {
                method: 'PUT',
                headers: { Authorization: this.auth, 'Content-Type': 'application/json' },
                body: JSON.stringify([{ data: value, ttl }]),
            }
        );
        if (!resp.ok) {
            throw new Error(`GoDaddy DNS API error ${resp.status}: ${await resp.text()}`);
        }
    }

    async removeTxtRecord(zone: string, name: string): Promise<void> {
        // GoDaddy doesn't have a DELETE for individual records — set to placeholder
        await this.setTxtRecord(zone, name, 'removed');
    }
}
