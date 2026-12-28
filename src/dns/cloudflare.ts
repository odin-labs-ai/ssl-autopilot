import type { DnsProvider } from '../types.js';

/** Cloudflare can show the content of a TXT record between double quotes */
const unquote = (content: string) => content.replace(/^"(.*)"$/, '$1');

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

    /** Returns the `result` of an API answer; throws when the call failed. */
    private async readResult(resp: Response): Promise<unknown> {
        const data = await resp.json().catch(() => null) as
            { success?: boolean; result?: unknown; errors?: Array<{ message: string }> } | null;
        // The documented answer to a record DELETE has no `success` field
        if (!resp.ok || !data || data.success === false) {
            const details = (data?.errors ?? []).map(e => e.message).join(', ');
            throw new Error(`Cloudflare DNS error ${resp.status}: ${details}`);
        }
        return data.result;
    }

    async setTxtRecord(zone: string, name: string, value: string | string[], ttl = 120): Promise<void> {
        const { zoneId, fqdn, records } = await this.listTxtRecords(zone, name);
        const present = records.map(record => unquote(record.content));

        for (const content of new Set([value].flat())) {
            if (present.includes(content)) continue;
            const resp = await fetch(
                `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records`,
                {
                    method: 'POST',
                    headers: {
                        Authorization: `Bearer ${this.apiToken}`,
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ type: 'TXT', name: fqdn, content, ttl }),
                }
            );
            await this.readResult(resp);
        }
    }

    private async listTxtRecords(zone: string, name: string) {
        const zoneId = await this.getZoneId(zone);
        const fqdn = name.endsWith(zone) ? name : `${name}.${zone}`;

        const resp = await fetch(
            `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records?type=TXT&name=${fqdn}`,
            { headers: { Authorization: `Bearer ${this.apiToken}` } }
        );
        const records = await this.readResult(resp) as Array<{ id: string; content: string }>;
        return { zoneId, fqdn, records };
    }

    async removeTxtRecord(zone: string, name: string, value: string | string[]): Promise<void> {
        const own = [value].flat();
        const { zoneId, records } = await this.listTxtRecords(zone, name);
        for (const record of records.filter(({ content }) => own.includes(unquote(content)))) {
            const deleted = await fetch(
                `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records/${record.id}`,
                { method: 'DELETE', headers: { Authorization: `Bearer ${this.apiToken}` } }
            );
            await this.readResult(deleted);
        }
    }
}
