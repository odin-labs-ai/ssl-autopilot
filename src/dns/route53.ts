import { createHash, createHmac } from 'crypto';
import type { DnsProvider } from '../types.js';

// Route 53 is a global service: requests are always signed for this region
const SIGNING_REGION = 'us-east-1';

function sha256Hex(data: string): string {
    return createHash('sha256').update(data).digest('hex');
}

/** Percent-encodes everything but the RFC 3986 unreserved characters. */
function awsEncode(text: string): string {
    return encodeURIComponent(text)
        .replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

// Values stay as Route 53 writes them, with their quotes and escapes
const valuesOf = (recordSet: string) => [...recordSet.matchAll(/<Value>([\s\S]*?)<\/Value>/g)].map(m => m[1]);

/** For comparing only: XML allows a quote to be written as itself or as an entity */
const unescapeQuotes = (value: string) => value.replace(/&(?:quot|#0*34|#x0*22);/g, '"');

const recordsXml = (values: string[]) =>
    `<ResourceRecords>${[...new Set(values)].map(v => `<ResourceRecord><Value>${v}</Value></ResourceRecord>`).join('')}</ResourceRecords>`;

/** The listed record set with other values; its TTL and everything else stay */
const withValues = (recordSet: string, values: string[]) =>
    recordSet.replace(/<ResourceRecords>[\s\S]*<\/ResourceRecords>/, () => recordsXml(values));

/**
 * AWS Route53 DNS provider using raw HTTP (no AWS SDK dependency).
 * Uses AWS Signature V4 for authentication.
 */
export class Route53DnsProvider implements DnsProvider {
    readonly name = 'route53';
    private accessKeyId: string;
    private secretAccessKey: string;
    private hostedZoneId: string | undefined;
    private zoneIds = new Map<string, string>();

    /** The configured region is accepted but has no effect, see SIGNING_REGION. */
    constructor(accessKeyId: string, secretAccessKey: string, _region?: string, hostedZoneId?: string) {
        this.accessKeyId = accessKeyId;
        this.secretAccessKey = secretAccessKey;
        this.hostedZoneId = hostedZoneId;
    }

    private sign(key: Buffer | string, data: string): Buffer {
        return createHmac('sha256', key).update(data).digest();
    }

    private async signedFetch(
        method: string,
        path: string,
        query: Record<string, string> = {},
        body?: string,
    ): Promise<Response> {
        const host = 'route53.amazonaws.com';
        const canonicalQuery = Object.entries(query)
            .map(([key, value]) => [awsEncode(key), awsEncode(value)])
            .sort(([a], [b]) => (a < b ? -1 : 1))
            .map(pair => pair.join('='))
            .join('&');
        const now = new Date();
        const dateStamp = now.toISOString().replace(/[-:]/g, '').slice(0, 8);
        const amzDate = now.toISOString().replace(/[-:]/g, '').slice(0, 15) + 'Z';
        const service = 'route53';
        const scope = `${dateStamp}/${SIGNING_REGION}/${service}/aws4_request`;

        const headers: Record<string, string> = {
            host,
            'x-amz-date': amzDate,
            'content-type': 'application/xml',
        };

        const payloadHash = sha256Hex(body || '');
        const headerKeys = Object.keys(headers).sort();
        const canonicalHeaders = headerKeys.map(k => `${k}:${headers[k]}\n`).join('');
        const signedHeaders = headerKeys.join(';');

        const canonicalRequest = [method, path, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join('\n');
        const canonicalHash = sha256Hex(canonicalRequest);
        const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, canonicalHash].join('\n');

        const kDate = this.sign(`AWS4${this.secretAccessKey}`, dateStamp);
        const kRegion = this.sign(kDate, SIGNING_REGION);
        const kService = this.sign(kRegion, service);
        const kSigning = this.sign(kService, 'aws4_request');
        const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex');

        headers['authorization'] = `AWS4-HMAC-SHA256 Credential=${this.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

        const url = `https://${host}${path}${canonicalQuery && `?${canonicalQuery}`}`;
        const resp = await fetch(url, { method, headers, body });
        if (!resp.ok) {
            throw new Error(`Route53 error ${resp.status}: ${await resp.text()}`);
        }
        return resp;
    }

    private async getHostedZoneId(zone: string): Promise<string> {
        if (this.hostedZoneId) return this.hostedZoneId;

        const wanted = zone.toLowerCase();
        const known = this.zoneIds.get(wanted);
        if (known) return known;

        // The answer starts at the first zone at or after dnsname, and private zones can share the name.
        const resp = await this.signedFetch('GET', '/2013-04-01/hostedzonesbyname', { dnsname: wanted, maxitems: '100' });
        const text = await resp.text();
        for (const [, entry] of text.matchAll(/<HostedZone>([\s\S]*?)<\/HostedZone>/g)) {
            const id = entry.match(/<Id>\/hostedzone\/(\w+)<\/Id>/)?.[1];
            const name = entry.match(/<Name>([^<]*)<\/Name>/)?.[1];
            if (id && name?.toLowerCase() === `${wanted}.` && entry.includes('<PrivateZone>false</PrivateZone>')) {
                this.zoneIds.set(wanted, id);
                return id;
            }
        }
        throw new Error(`Route53: public hosted zone for '${zone}' not found`);
    }

    private async changeRecordSet(zoneId: string, action: 'UPSERT' | 'DELETE', recordSet: string): Promise<void> {
        const body = `<?xml version="1.0" encoding="UTF-8"?>
<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ChangeBatch>
    <Changes>
      <Change>
        <Action>${action}</Action>
        ${recordSet}
      </Change>
    </Changes>
  </ChangeBatch>
</ChangeResourceRecordSetsRequest>`;

        await this.signedFetch('POST', `/2013-04-01/hostedzone/${zoneId}/rrset`, {}, body);
    }

    /** Returns the TXT record set at `fqdn` as Route 53 lists it, or null when there is none. */
    private async findTxtRecordSet(zoneId: string, fqdn: string): Promise<string | null> {
        const resp = await this.signedFetch(
            'GET',
            `/2013-04-01/hostedzone/${zoneId}/rrset`,
            { name: fqdn, type: 'TXT', maxitems: '1' },
        );
        const recordSet = (await resp.text()).match(/<ResourceRecordSet>[\s\S]*?<\/ResourceRecordSet>/)?.[0];
        if (!recordSet) return null;

        // The listing starts at the first set at or after the name, and writes special characters as \ooo (octal)
        const listedName = recordSet.match(/<Name>([^<]*)<\/Name>/)?.[1]
            .replace(/\\([0-7]{3})/g, (_, octal: string) => String.fromCharCode(parseInt(octal, 8)));
        const listedType = recordSet.match(/<Type>([^<]*)<\/Type>/)?.[1];
        return listedName === fqdn.toLowerCase() && listedType === 'TXT' ? recordSet : null;
    }

    async setTxtRecord(zone: string, name: string, value: string | string[], ttl = 60): Promise<void> {
        const zoneId = await this.getHostedZoneId(zone);
        const fqdn = name.endsWith(zone) ? `${name}.` : `${name}.${zone}.`;
        const wanted = [value].flat().map(v => `"${v}"`);

        const listed = await this.findTxtRecordSet(zoneId, fqdn);
        if (listed) {
            // Version 1.0.0 left the value "removed" behind instead of deleting its records
            const present = valuesOf(listed).filter(v => unescapeQuotes(v) !== '"removed"');
            const missing = wanted.filter(v => !present.some(p => unescapeQuotes(p) === v));
            await this.changeRecordSet(zoneId, 'UPSERT', withValues(listed, [...present, ...missing]));
            return;
        }

        await this.changeRecordSet(zoneId, 'UPSERT', `<ResourceRecordSet>
          <Name>${fqdn}</Name>
          <Type>TXT</Type>
          <TTL>${ttl}</TTL>
          ${recordsXml(wanted)}
        </ResourceRecordSet>`);
    }

    async removeTxtRecord(zone: string, name: string, value: string | string[]): Promise<void> {
        const zoneId = await this.getHostedZoneId(zone);
        const fqdn = name.endsWith(zone) ? `${name}.` : `${name}.${zone}.`;

        const listed = await this.findTxtRecordSet(zoneId, fqdn);
        if (!listed) return;

        const own = [value].flat().map(v => `"${v}"`);
        const present = valuesOf(listed);
        const others = present.filter(v => !own.includes(unescapeQuotes(v)));
        if (others.length === present.length) return;

        // Route 53 deletes only an exact match, so the listed set is sent back unchanged
        if (others.length) await this.changeRecordSet(zoneId, 'UPSERT', withValues(listed, others));
        else await this.changeRecordSet(zoneId, 'DELETE', listed);
    }
}
