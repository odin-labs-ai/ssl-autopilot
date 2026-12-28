import type { CertInstaller, InstallerConfig } from '../types.js';
import { CpanelInstaller } from './cpanel.js';
import { TraefikInstaller } from './traefik.js';
import { FileInstaller } from './file.js';

export function createInstaller(config: InstallerConfig): CertInstaller {
    switch (config.type) {
        case 'cpanel':
            return new CpanelInstaller(config.host, config.username, config.apiToken);
        case 'traefik':
            return new TraefikInstaller(config.certFile, config.keyFile, config.reloadCommand, config.groupReadableKey === true);
        case 'file':
            return new FileInstaller(config.certDir, config.groupReadableKey === true);
        default:
            throw new Error(`Unknown installer: ${(config as { type: string }).type}`);
    }
}

export { CpanelInstaller } from './cpanel.js';
export { TraefikInstaller } from './traefik.js';
export { FileInstaller } from './file.js';
