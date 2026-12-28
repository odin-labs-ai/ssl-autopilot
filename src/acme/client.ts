import acme from 'acme-client';
import { execFileSync } from 'child_process';
import type { CertFiles, DnsProvider, DomainConfig } from '../types.js';

export interface AcmeOptions {
    environment: 'production' | 'staging';
    log: (msg: string) => void;
    /** Returns all TXT values of `fqdn` as seen by resolver `ns` (default: nslookup) */
    lookupTxt?: (fqdn: string, ns: string) => string[];
    /** Waits the given number of milliseconds (default: setTimeout) */
    sleep?: (ms: number) => Promise<void>;
}

function queryDnsTxt(fqdn: string, ns: string): string[] {
    try {
        const out = execFileSync('nslookup', ['-type=TXT', `${fqdn}.`, ns], {
            encoding: 'utf8',
            timeout: 5000,
            stdio: ['ignore', 'pipe', 'ignore'],
        });
        return [...out.matchAll(/"([^"]+)"/g)].map(m => m[1]);
    } catch {
        return [];
    }
}

export async function obtainCertificate(
    config: DomainConfig,
    dnsProvider: DnsProvider,
    options: AcmeOptions,
): Promise<CertFiles> {
    const {
        log,
        lookupTxt = queryDnsTxt,
        sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms)),
    } = options;
    const domains = [config.domain, ...(config.altNames || [])];
    const zone = config.domain;

    const directoryUrl = options.environment === 'staging'
        ? acme.directory.letsencrypt.staging
        : acme.directory.letsencrypt.production;

    // Step 1: ACME client + order
    log('Creating ACME account and order...');
    const client = new acme.Client({
        directoryUrl,
        accountKey: await acme.crypto.createPrivateKey(),
    });
    await client.createAccount({ termsOfServiceAgreed: true, contact: [config.contact] });
    const order = await client.createOrder({
        identifiers: domains.map(d => ({ type: 'dns', value: d })),
    });

    // Step 2: Get challenges
    const authorizations = await client.getAuthorizations(order);
    const challenges: Array<{
        challenge: acme.Authorization['challenges'][0];
        domain: string;
    }> = [];
    // A domain and its wildcard share one record name, each with its own value
    const records = new Map<string, Set<string>>();

    for (const auth of authorizations) {
        const ch = auth.challenges.find(c => c.type === 'dns-01');
        if (!ch) throw new Error(`No dns-01 challenge for ${auth.identifier.value}`);
        // acme-client v5 already computes the DNS record value for dns-01
        const value = await client.getChallengeKeyAuthorization(ch);
        const domain = auth.identifier.value;
        const prefix = domain === zone ? '_acme-challenge' : `_acme-challenge.${domain.replace(`.${zone}`, '')}`;
        challenges.push({ challenge: ch, domain });
        records.set(prefix, (records.get(prefix) ?? new Set<string>()).add(value));
    }

    const attempted: string[] = [];
    let keyPem: string;
    let fullchain: string;
    try {
        // Step 3: Set DNS records
        log('Setting DNS TXT records...');
        for (const [name, values] of records) {
            attempted.push(name);
            await dnsProvider.setTxtRecord(zone, name, [...values]);
            log(`  ${name}.${zone} = ${[...values].join(', ')}`);
        }

        // Step 4: Wait for propagation
        log('Waiting for DNS propagation...');
        const resolvers = ['8.8.8.8', '1.1.1.1'];
        const maxWait = 180; // 30 minutes in 10s intervals
        for (let i = 1; i <= maxWait; i++) {
            const allOk = [...records].every(([name, values]) => resolvers.every(ns => {
                const visible = lookupTxt(`${name}.${zone}`, ns);
                return [...values].every(v => visible.includes(v));
            }));
            if (allOk) {
                log(`  Propagated after ${i * 10}s`);
                break;
            }
            if (i % 6 === 1) {
                log(`  [${i * 10}s] Still waiting...`);
            }
            if (i === maxWait) throw new Error('DNS propagation timeout (30 minutes)');
            await sleep(10000);
        }

        // Step 5: Safety buffer
        log('Safety buffer 60s...');
        await sleep(60000);

        // Step 6: Complete challenges
        log('Completing ACME challenges...');
        for (const c of challenges) {
            await client.completeChallenge(c.challenge);
            log(`  ${c.domain} submitted`);
        }
        log('Waiting for validation...');
        const validOrder = await client.waitForValidStatus(order);

        // Step 7: Finalize and download
        log('Downloading certificate...');
        const [key, csr] = await acme.crypto.createCsr({
            commonName: config.domain,
            altNames: domains,
        });
        const finalOrder = await client.finalizeOrder(validOrder, csr);
        const cert = await client.getCertificate(finalOrder);
        keyPem = key.toString();
        fullchain = cert.toString();
    } finally {
        // Step 8: Cleanup DNS
        log('Cleaning up DNS records...');
        for (const name of attempted) {
            try {
                await dnsProvider.removeTxtRecord(zone, name, [...records.get(name)!]);
            } catch (e) {
                log(`  Could not remove ${name}.${zone}: ${e instanceof Error ? e.message : String(e)}`);
            }
        }
    }

    // Parse cert chain
    const parts = fullchain.split(/(?=-----BEGIN CERTIFICATE-----)/);
    const certPem = parts[0];
    const cabundle = parts.length > 1 ? parts.slice(1).join('') : '';

    return { key: keyPem, cert: certPem, fullchain, cabundle };
}
