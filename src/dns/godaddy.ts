import type { DnsProvider } from '../types.js';

interface TxtRecord {
    data: string;
    ttl?: number;
}

/** GoDaddy can only replace or delete all TXT records of a name, so the records of others are read and sent back. */
export class GoDaddyDnsProvider implements DnsProvider {
    readonly name = 'godaddy';
    private auth: string;

    constructor(apiKey: string, apiSecret: string) {
        this.auth = `sso-key ${apiKey}:${apiSecret}`;
    }

    /** Returns null when there is no such record set (404) */
    private async request(method: string, zone: string, name: string, records?: TxtRecord[]): Promise<Response | null> {
        const resp = await fetch(`https://api.godaddy.com/v1/domains/${zone}/records/TXT/${name}`, {
            method,
            headers: { Authorization: this.auth, ...(records && { 'Content-Type': 'application/json' }) },
            body: records && JSON.stringify(records),
        });
        if (resp.status === 404 && method !== 'PUT') return null;
        if (!resp.ok) throw new Error(`GoDaddy DNS API error ${resp.status}: ${await resp.text()}`);
        return resp;
    }

    private async listTxtRecords(zone: string, name: string): Promise<TxtRecord[]> {
        const resp = await this.request('GET', zone, name);
        const records = resp ? await resp.json() as TxtRecord[] : [];
        return records.map(({ data, ttl }) => ({ data, ttl }));
    }

    async setTxtRecord(zone: string, name: string, value: string | string[], ttl = 600): Promise<void> {
        // Version 1.0.0 left the value "removed" behind instead of deleting its records
        const present = (await this.listTxtRecords(zone, name)).filter(({ data }) => data && data !== 'removed');
        const missing = [...new Set([value].flat())].filter(v => !present.some(({ data }) => data === v));
        await this.request('PUT', zone, name, [...present, ...missing.map(data => ({ data, ttl }))]);
    }

    async removeTxtRecord(zone: string, name: string, value: string | string[]): Promise<void> {
        const own = [value].flat();
        const present = await this.listTxtRecords(zone, name);
        const others = present.filter(({ data }) => !own.includes(data));
        if (others.length === present.length) return;

        if (others.length) await this.request('PUT', zone, name, others);
        else await this.request('DELETE', zone, name);
    }
}
