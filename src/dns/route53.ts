import { createHmac } from 'crypto';
import type { DnsProvider } from '../types.js';

/**
 * AWS Route53 DNS provider using raw HTTP (no AWS SDK dependency).
 * Uses AWS Signature V4 for authentication.
 */
export class Route53DnsProvider implements DnsProvider {
    readonly name = 'route53';
    private accessKeyId: string;
    private secretAccessKey: string;
    private region: string;
    private hostedZoneId: string | undefined;

    constructor(accessKeyId: string, secretAccessKey: string, region = 'us-east-1', hostedZoneId?: string) {
        this.accessKeyId = accessKeyId;
        this.secretAccessKey = secretAccessKey;
        this.region = region;
        this.hostedZoneId = hostedZoneId;
    }

    private sign(key: Buffer | string, data: string): Buffer {
        return createHmac('sha256', key).update(data).digest();
    }

    private async signedFetch(method: string, path: string, body?: string): Promise<Response> {
        const host = 'route53.amazonaws.com';
        const now = new Date();
        const dateStamp = now.toISOString().replace(/[-:]/g, '').slice(0, 8);
        const amzDate = now.toISOString().replace(/[-:]/g, '').slice(0, 15) + 'Z';
        const service = 'route53';
        const scope = `${dateStamp}/${this.region}/${service}/aws4_request`;

        const headers: Record<string, string> = {
            host,
            'x-amz-date': amzDate,
            'content-type': 'application/xml',
        };

        const payloadHash = createHmac('sha256', '').update(body || '').digest('hex');
        const headerKeys = Object.keys(headers).sort();
        const canonicalHeaders = headerKeys.map(k => `${k}:${headers[k]}\n`).join('');
        const signedHeaders = headerKeys.join(';');

        const canonicalRequest = [method, path, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
        const canonicalHash = createHmac('sha256', '').update(canonicalRequest).digest('hex');
        const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, canonicalHash].join('\n');

        const kDate = this.sign(`AWS4${this.secretAccessKey}`, dateStamp);
        const kRegion = this.sign(kDate, this.region);
        const kService = this.sign(kRegion, service);
        const kSigning = this.sign(kService, 'aws4_request');
        const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex');

        headers['authorization'] = `AWS4-HMAC-SHA256 Credential=${this.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

        return fetch(`https://${host}${path}`, { method, headers, body });
    }

    private async getHostedZoneId(zone: string): Promise<string> {
        if (this.hostedZoneId) return this.hostedZoneId;

        const resp = await this.signedFetch('GET', `/2013-04-01/hostedzonesbyname?dnsname=${zone}&maxitems=1`);
        const text = await resp.text();
        const match = text.match(/<Id>\/hostedzone\/([\w]+)<\/Id>/);
        if (!match) throw new Error(`Route53: hosted zone for '${zone}' not found`);
        this.hostedZoneId = match[1];
        return this.hostedZoneId;
    }

    async setTxtRecord(zone: string, name: string, value: string, ttl = 60): Promise<void> {
        const zoneId = await this.getHostedZoneId(zone);
        const fqdn = name.endsWith(zone) ? `${name}.` : `${name}.${zone}.`;

        const body = `<?xml version="1.0" encoding="UTF-8"?>
<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ChangeBatch>
    <Changes>
      <Change>
        <Action>UPSERT</Action>
        <ResourceRecordSet>
          <Name>${fqdn}</Name>
          <Type>TXT</Type>
          <TTL>${ttl}</TTL>
          <ResourceRecords>
            <ResourceRecord><Value>"${value}"</Value></ResourceRecord>
          </ResourceRecords>
        </ResourceRecordSet>
      </Change>
    </Changes>
  </ChangeBatch>
</ChangeResourceRecordSetsRequest>`;

        const resp = await this.signedFetch('POST', `/2013-04-01/hostedzone/${zoneId}/rrset`, body);
        if (!resp.ok) {
            throw new Error(`Route53 error ${resp.status}: ${await resp.text()}`);
        }
    }

    async removeTxtRecord(zone: string, name: string): Promise<void> {
        // Route53 requires knowing the current value to delete — upsert a placeholder
        await this.setTxtRecord(zone, name, 'removed', 60);
    }
}
