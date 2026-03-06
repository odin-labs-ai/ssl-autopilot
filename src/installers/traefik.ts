import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import type { CertFiles, CertInfo, CertInstaller } from '../types.js';

export class TraefikInstaller implements CertInstaller {
    readonly name = 'traefik';
    private certFile: string;
    private keyFile: string;
    private reloadCommand?: string;

    constructor(certFile: string, keyFile: string, reloadCommand?: string) {
        this.certFile = certFile;
        this.keyFile = keyFile;
        this.reloadCommand = reloadCommand;
    }

    async install(domain: string, files: CertFiles): Promise<{ success: boolean; message: string }> {
        try {
            // Write cert (fullchain) and key
            fs.mkdirSync(path.dirname(this.certFile), { recursive: true });
            fs.mkdirSync(path.dirname(this.keyFile), { recursive: true });
            fs.writeFileSync(this.certFile, files.fullchain);
            fs.writeFileSync(this.keyFile, files.key);

            // Reload Traefik if command provided
            if (this.reloadCommand) {
                execSync(this.reloadCommand, { timeout: 10000 });
            }

            return {
                success: true,
                message: `Certificate written to ${this.certFile} and ${this.keyFile}${this.reloadCommand ? ' (Traefik reloaded)' : ' (Traefik auto-detects file changes)'}`,
            };
        } catch (e) {
            return {
                success: false,
                message: `Failed to install: ${e instanceof Error ? e.message : String(e)}`,
            };
        }
    }

    async checkCurrent(domain: string): Promise<CertInfo | null> {
        if (!fs.existsSync(this.certFile)) return null;

        try {
            // Parse cert with openssl
            const out = execSync(
                `openssl x509 -in "${this.certFile}" -noout -subject -enddate -startdate -serial -ext subjectAltName 2>&1`,
                { encoding: 'utf8', timeout: 5000 }
            );

            const notAfterMatch = out.match(/notAfter=(.+)/);
            const notBeforeMatch = out.match(/notBefore=(.+)/);
            const serialMatch = out.match(/serial=(\S+)/);
            const subjectMatch = out.match(/subject=.*CN\s*=\s*(.+)/);
            const sanMatch = out.match(/DNS:([^\n]+)/);

            const notAfter = notAfterMatch ? new Date(notAfterMatch[1]) : new Date();
            const altNames = sanMatch
                ? sanMatch[1].split(',').map(s => s.trim().replace('DNS:', ''))
                : [domain];

            return {
                domain: subjectMatch?.[1]?.trim() || domain,
                issuer: 'file-based',
                notBefore: notBeforeMatch ? new Date(notBeforeMatch[1]) : new Date(),
                notAfter,
                daysRemaining: Math.floor((notAfter.getTime() - Date.now()) / 86400000),
                altNames,
                serialNumber: serialMatch?.[1] || '',
            };
        } catch {
            return null;
        }
    }
}
