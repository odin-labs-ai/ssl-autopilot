import type { CertFiles, CertInfo, CertInstaller } from '../types.js';

export class CpanelInstaller implements CertInstaller {
    readonly name = 'cpanel';
    private host: string;
    private auth: string;

    constructor(host: string, username: string, apiToken: string) {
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

        const resp = await fetch(`${this.host}/execute/SSL/install_ssl`, {
            method: 'POST',
            headers: {
                Authorization: this.auth,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: params.toString(),
        });

        const result = await resp.json() as {
            status: number;
            data?: { message?: string; domain?: string; working_domains?: string[] };
            errors?: string[];
        };

        if (result.errors?.length) {
            return { success: false, message: result.errors.join(', ') };
        }

        return {
            success: true,
            message: result.data?.message || `Certificate installed for ${domain}`,
        };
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
