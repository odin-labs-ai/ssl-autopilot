import { execFileSync } from 'child_process';
import { assertHostname } from './domain.js';

/** Reads the certificate a server shows on port 443. No shell: the domain is one argument, never part of a command line. */
export function getLiveCertInfo(domain: string): string {
    assertHostname(domain);
    const run = (args: string[], input: string) => execFileSync('openssl', args, {
        input, encoding: 'utf8', timeout: 10000, stdio: ['pipe', 'pipe', 'ignore'],
    });
    try {
        const shown = run(['s_client', '-servername', domain, '-connect', `${domain}:443`], '');
        const out = run(['x509', '-noout', '-subject', '-issuer', '-dates', '-ext', 'subjectAltName', '-serial'], shown);
        return out.trim() || `Could not retrieve certificate for ${domain}`;
    } catch {
        return `Could not connect to ${domain}:443`;
    }
}
