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
    | { type: 'traefik'; certFile: string; keyFile: string; reloadCommand?: string }
    | { type: 'file'; certDir: string };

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
    setTxtRecord(zone: string, name: string, value: string, ttl?: number): Promise<void>;
    removeTxtRecord(zone: string, name: string): Promise<void>;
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
