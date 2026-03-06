import fs from 'fs';
import path from 'path';
import os from 'os';
import type { AutopilotConfig, DomainConfig } from './types.js';

const CONFIG_DIR = path.join(os.homedir(), '.ssl-autopilot');
const CONFIG_FILE = path.join(CONFIG_DIR, 'config.json');

export function getConfigDir(): string {
    return CONFIG_DIR;
}

export function loadConfig(): AutopilotConfig {
    if (!fs.existsSync(CONFIG_FILE)) {
        return { domains: [] };
    }
    return JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
}

export function saveConfig(config: AutopilotConfig): void {
    fs.mkdirSync(CONFIG_DIR, { recursive: true });
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2));
}

export function addDomain(domain: DomainConfig): AutopilotConfig {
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
