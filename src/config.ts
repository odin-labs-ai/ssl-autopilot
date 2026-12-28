import fs from 'fs';
import path from 'path';
import os from 'os';
import { assertHostname } from './domain.js';
import { replaceFiles } from './installers/replace-files.js';
import type { AutopilotConfig, DomainConfig, InstallerConfig } from './types.js';

const CONFIG_DIR = path.join(os.homedir(), '.ssl-autopilot');
const CONFIG_FILE = path.join(CONFIG_DIR, 'config.json');

export function getConfigDir(): string {
    return CONFIG_DIR;
}

/**
 * Gives existing settings and backups of private keys owner-only rights; older versions left them readable by others.
 * Others can still pass through the settings folder itself, because certificates may be served from a folder in it.
 */
export function secureStoredFiles(log: (msg: string) => void): void {
    if (process.platform === 'win32') return; // has no such modes

    const restrict = (file: string, forbidden: number) => {
        const { mode } = fs.statSync(file);
        if (!(mode & forbidden)) return false;
        fs.chmodSync(file, mode & 0o777 & ~forbidden);
        return true;
    };
    const attempt = (file: string, action: () => void) => {
        try {
            action();
        } catch (e) {
            log(`Warning: could not make ${file} private, do this yourself: ${e instanceof Error ? e.message : String(e)}`);
        }
    };
    const closeFile = (file: string, content: string) => attempt(file, () => {
        if (restrict(file, 0o077)) {
            log(`${file} was open to other users and is now only for its owner. If others use this computer, replace the ${content} in it.`);
        }
    });
    const closeFolder = (folder: string) => attempt(folder, () => {
        restrict(folder, 0o077);
        for (const entry of fs.readdirSync(folder, { withFileTypes: true })) {
            const full = path.join(folder, entry.name);
            // A link is neither a folder nor a file here, so nothing outside the backups is changed
            if (entry.isDirectory()) closeFolder(full);
            else if (entry.isFile() && entry.name === 'privkey.pem') closeFile(full, 'private key');
        }
    });

    if (fs.existsSync(CONFIG_DIR)) attempt(CONFIG_DIR, () => { restrict(CONFIG_DIR, 0o022); });
    if (fs.existsSync(CONFIG_FILE)) closeFile(CONFIG_FILE, 'API keys');
    const backups = path.join(CONFIG_DIR, 'backups');
    if (fs.existsSync(backups)) closeFolder(backups);
}

/**
 * Takes over what only the owner can set, from the installer in the settings file, when the new one writes the same files.
 * Returns the names of the settings that were not taken over.
 */
export function keepOwnerSettings(next: InstallerConfig, previous?: InstallerConfig): string[] {
    if (!previous || previous.type === 'cpanel') return [];
    const { reloadCommand, groupReadableKey } = previous as Extract<InstallerConfig, { type: 'traefik' }>;
    const kept = Object.fromEntries(Object.entries({ reloadCommand, groupReadableKey }).filter(([, value]) => value !== undefined));
    const sameFiles = previous.type === 'traefik'
        ? next.type === 'traefik' && next.certFile === previous.certFile && next.keyFile === previous.keyFile
        : next.type === 'file' && next.certDir === previous.certDir;
    if (!sameFiles) return Object.keys(kept);
    Object.assign(next, kept);
    return [];
}

export function loadConfig(): AutopilotConfig {
    if (!fs.existsSync(CONFIG_FILE)) {
        return { domains: [] };
    }
    return JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
}

export function saveConfig(config: AutopilotConfig): void {
    fs.mkdirSync(CONFIG_DIR, { recursive: true });
    // Holds the keys of the DNS provider and the control panel: only for its owner, also when the file already existed
    replaceFiles([{ path: CONFIG_FILE, content: JSON.stringify(config, null, 2), secret: true }]);
}

export function addDomain(domain: DomainConfig): AutopilotConfig {
    [domain.domain, ...(domain.altNames ?? [])].forEach(assertHostname);
    const config = loadConfig();
    const idx = config.domains.findIndex(d => d.domain === domain.domain);
    if (idx >= 0) {
        config.domains[idx] = domain;
    } else {
        config.domains.push(domain);
    }
    saveConfig(config);
    return config;
}

export function removeDomain(domain: string): AutopilotConfig {
    const config = loadConfig();
    config.domains = config.domains.filter(d => d.domain !== domain);
    saveConfig(config);
    return config;
}

export function getDomain(domain: string): DomainConfig | undefined {
    return loadConfig().domains.find(d => d.domain === domain);
}
