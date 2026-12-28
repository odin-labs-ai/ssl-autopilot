export interface DomainConfig {
    domain: string;
    altNames?: string[];
    contact: string;
    dns: DnsProviderConfig;
    installer: InstallerConfig;
    /** Renew when fewer than this many days remain (default: 30) */
    renewBeforeDays?: number;
}

export type DnsProviderConfig =
    | { provider: 'godaddy'; apiKey: string; apiSecret: string }
    | { provider: 'cloudflare'; apiToken: string; zoneId?: string }
    | { provider: 'route53'; accessKeyId: string; secretAccessKey: string; region?: string; hostedZoneId?: string };

export type InstallerConfig =
    | { type: 'cpanel'; host: string; username: string; apiToken: string }
    | { type: 'traefik'; certFile: string; keyFile: string } & OwnerSettings & { reloadCommand?: string | string[] }
    | { type: 'file'; certDir: string } & OwnerSettings;

/** Only read from the settings file, never accepted from a caller of the MCP tools (as is `reloadCommand`) */
export interface OwnerSettings {
    /** The group of the key file may read it (mode 0640 instead of 0600) */
    groupReadableKey?: boolean;
}

export interface CertInfo {
    domain: string;
    issuer: string;
    notBefore: Date;
    notAfter: Date;
    daysRemaining: number;
    altNames: string[];
    serialNumber: string;
}

export interface CertFiles {
    key: string;
    cert: string;
    fullchain: string;
    cabundle: string;
}

export interface RenewalResult {
    domain: string;
    success: boolean;
    message: string;
    certInfo?: CertInfo;
    files?: CertFiles;
}

export interface DnsProvider {
    name: string;
    /** Adds the value(s) to the TXT records at `name`; values that are already there stay. */
    setTxtRecord(zone: string, name: string, value: string | string[], ttl?: number): Promise<void>;
    /** Deletes only the given value(s) at `name`; succeeds when they are not there. */
    removeTxtRecord(zone: string, name: string, value: string | string[]): Promise<void>;
}

export interface CertInstaller {
    name: string;
    install(domain: string, files: CertFiles): Promise<{ success: boolean; message: string }>;
    checkCurrent?(domain: string): Promise<CertInfo | null>;
}

export interface AutopilotConfig {
    domains: DomainConfig[];
    /** Let's Encrypt environment: 'production' | 'staging' (default: 'production') */
    acmeEnvironment?: 'production' | 'staging';
    /** Directory for cert backups (default: ~/.ssl-autopilot/backups) */
    backupDir?: string;
}

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';
