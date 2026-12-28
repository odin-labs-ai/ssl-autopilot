import type { CertFiles, CertInfo, CertInstaller } from '../types.js';

interface InstallAnswer {
    status?: number;
    data?: { message?: string; domain?: string; working_domains?: string[] } | null;
    errors?: string[] | string | null;
}

export class CpanelInstaller implements CertInstaller {
    readonly name = 'cpanel';
    private host: string;
    private auth: string;
    private apiToken: string;

    constructor(host: string, username: string, apiToken: string) {
        this.apiToken = apiToken;
        this.host = host.replace(/\/$/, '');
        if (!this.host.includes('://')) this.host = `https://${this.host}`;
        if (!this.host.includes(':2083')) this.host += ':2083';
        this.auth = `cpanel ${username}:${apiToken}`;
    }

    async install(domain: string, files: CertFiles): Promise<{ success: boolean; message: string }> {
        const params = new URLSearchParams();
        params.append('domain', domain);
        params.append('cert', files.cert);
        params.append('key', files.key);
        params.append('cabundle', files.cabundle);

        const fail = (message: string) => ({ success: false, message: this.redact(message, files.key) });

        let resp: Response;
        try {
            resp = await fetch(`${this.host}/execute/SSL/install_ssl`, {
                method: 'POST',
                headers: {
                    Authorization: this.auth,
                    'Content-Type': 'application/x-www-form-urlencoded',
                },
                body: params.toString(),
            });
        } catch (e) {
            const cause = e instanceof Error ? e.cause as { message?: string; code?: string } | undefined : undefined;
            const detail = cause?.message || cause?.code;
            return fail(`cPanel request failed: ${e instanceof Error ? e.message : String(e)}${detail ? ` (${detail})` : ''}`);
        }

        let result: InstallAnswer | null;
        try {
            result = await resp.json() as InstallAnswer | null;
        } catch {
            return fail(`cPanel answered HTTP ${resp.status} without valid JSON`);
        }

        const errors = [result?.errors ?? []].flat().join(', ');
        if (!resp.ok) return fail(`cPanel answered HTTP ${resp.status}${errors ? `: ${errors}` : ''}`);
        if (errors) return fail(errors);
        if (result?.status !== 1) return fail(`cPanel did not confirm the installation (HTTP ${resp.status})`);

        return {
            success: true,
            message: result.data?.message || `Certificate installed for ${domain}`,
        };
    }

    /** Removes the API token and the private key, also when only some lines of the key are quoted */
    private redact(message: string, key: string): string {
        const keyLines = key.split(/\r?\n/).filter(line => line.length >= 8);
        return [this.apiToken.trim(), key.trim(), ...keyLines]
            .filter(Boolean)
            .reduce((text, secret) => text.replaceAll(secret, '[redacted]'), message);
    }

    async checkCurrent(domain: string): Promise<CertInfo | null> {
        const resp = await fetch(`${this.host}/execute/SSL/installed_hosts`, {
            headers: { Authorization: this.auth },
        });
        const result = await resp.json() as {
            data?: Array<{
                servername: string;
                certificate: {
                    issuer_text?: string;
                    not_before?: number;
                    not_after?: number;
                    domains?: string[];
                    serial_number_hex?: string;
                };
            }>;
        };

        const host = result.data?.find(h => h.servername === domain);
        if (!host?.certificate) return null;

        const c = host.certificate;
        const notAfter = new Date((c.not_after || 0) * 1000);
        return {
            domain,
            issuer: c.issuer_text || 'unknown',
            notBefore: new Date((c.not_before || 0) * 1000),
            notAfter,
            daysRemaining: Math.floor((notAfter.getTime() - Date.now()) / 86400000),
            altNames: c.domains || [domain],
            serialNumber: c.serial_number_hex || '',
        };
    }
}
