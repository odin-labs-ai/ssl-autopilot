import fs from 'fs';
import path from 'path';
import { getConfigDir, loadConfig, secureStoredFiles } from './config.js';
import { assertHostname } from './domain.js';
import { createDnsProvider } from './dns/index.js';
import { createInstaller } from './installers/index.js';
import { replaceFiles } from './installers/replace-files.js';
import { obtainCertificate } from './acme/client.js';
import type { DomainConfig } from './types.js';

export interface RenewOptions {
    force: boolean;
    log: (msg: string) => void;
    /** Gets the certificate (default: Let's Encrypt) */
    obtain?: typeof obtainCertificate;
}

/** Renews one domain. Returns the message of the installer, or null when no renewal was needed. Throws on every failure. */
export async function renewDomain(cfg: DomainConfig, { force, log, obtain = obtainCertificate }: RenewOptions): Promise<string | null> {
    const { domain } = cfg;
    [domain, ...(cfg.altNames ?? [])].forEach(assertHostname);
    secureStoredFiles(log);
    const installer = createInstaller(cfg.installer);
    const renewBefore = cfg.renewBeforeDays ?? 30;

    if (!force && installer.checkCurrent) {
        const current = await installer.checkCurrent(domain);
        if (current && current.daysRemaining > renewBefore) {
            log(`Certificate still valid for ${current.daysRemaining} days (renew threshold: ${renewBefore}). Use force to override.`);
            return null;
        }
    }

    log(`Starting renewal for ${domain}`);
    const files = await obtain(cfg, createDnsProvider(cfg.dns), {
        environment: loadConfig().acmeEnvironment || 'production',
        log,
    });

    const backupDir = path.join(getConfigDir(), 'backups', domain, new Date().toISOString().replace(/[:.]/g, '-'));
    fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
    replaceFiles([
        { path: path.join(backupDir, 'privkey.pem'), content: files.key, secret: true },
        { path: path.join(backupDir, 'cert.pem'), content: files.cert },
        { path: path.join(backupDir, 'fullchain.pem'), content: files.fullchain },
        { path: path.join(backupDir, 'chain.pem'), content: files.cabundle },
    ]);
    log(`Backup saved to ${backupDir}`);

    log('Installing certificate...');
    const result = await installer.install(domain, files);
    if (!result.success) throw new Error(result.message);
    log(`Installed: ${result.message}`);
    return result.message;
}
