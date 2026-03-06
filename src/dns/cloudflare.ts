import type { DnsProvider } from '../types.js';

export class CloudflareDnsProvider implements DnsProvider {
    readonly name = 'cloudflare';
    private apiToken: string;
    private zoneId: string | undefined;

    constructor(apiToken: string, zoneId?: string) {
        this.apiToken = apiToken;
        this.zoneId = zoneId;
    }

    private async getZoneId(zone: string): Promise<string> {
        if (this.zoneId) return this.zoneId;

        const resp = await fetch(
            `https://api.cloudflare.com/client/v4/zones?name=${zone}`,
            { headers: { Authorization: `Bearer ${this.apiToken}` } }
        );
        const data = await resp.json() as { success: boolean; result: Array<{ id: string }> };
        if (!data.success || !data.result.length) {
            throw new Error(`Cloudflare: zone '${zone}' not found`);
        }
        this.zoneId = data.result[0].id;
        return this.zoneId;
    }

    async setTxtRecord(zone: string, name: string, value: string, ttl = 120): Promise<void> {
        const zoneId = await this.getZoneId(zone);
        const fqdn = name.endsWith(zone) ? name : `${name}.${zone}`;

        // Delete existing TXT records with the same name
        const existing = await fetch(
            `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records?type=TXT&name=${fqdn}`,
            { headers: { Authorization: `Bearer ${this.apiToken}` } }
        );
        const records = await existing.json() as { result: Array<{ id: string }> };
        for (const record of records.result || []) {
            await fetch(
                `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records/${record.id}`,
                { method: 'DELETE', headers: { Authorization: `Bearer ${this.apiToken}` } }
            );
        }

        // Create new record
        const resp = await fetch(
            `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records`,
            {
                method: 'POST',
                headers: {
                    Authorization: `Bearer ${this.apiToken}`,
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ type: 'TXT', name: fqdn, content: value, ttl }),
            }
        );
        const result = await resp.json() as { success: boolean; errors: Array<{ message: string }> };
        if (!result.success) {
            throw new Error(`Cloudflare DNS error: ${result.errors.map(e => e.message).join(', ')}`);
        }
    }

    async removeTxtRecord(zone: string, name: string): Promise<void> {
        const zoneId = await this.getZoneId(zone);
        const fqdn = name.endsWith(zone) ? name : `${name}.${zone}`;

        const resp = await fetch(
            `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records?type=TXT&name=${fqdn}`,
            { headers: { Authorization: `Bearer ${this.apiToken}` } }
        );
        const records = await resp.json() as { result: Array<{ id: string }> };
        for (const record of records.result || []) {
            await fetch(
                `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records/${record.id}`,
                { method: 'DELETE', headers: { Authorization: `Bearer ${this.apiToken}` } }
            );
        }
    }
}
