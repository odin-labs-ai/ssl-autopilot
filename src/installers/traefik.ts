import fs from 'fs';
import path from 'path';
import { execFileSync } from 'child_process';
import type { CertFiles, CertInfo, CertInstaller } from '../types.js';
import { replaceFiles, withClosedKeys } from './replace-files.js';

/**
 * Returns the program and its arguments, or null when there is no command. It never goes through a shell:
 * text is split on spaces, and text that needs a shell is refused instead of being run differently.
 */
function parseReloadCommand(command: unknown): string[] | null {
    if (command === undefined || command === null) return null;
    if (typeof command === 'string') {
        const words = command.split(' ').filter(Boolean);
        if (!words.length) return null;
        if (/^[\w@%+=:,./ -]+$/.test(command) && !words[0].includes('=')) return words;
    } else if (Array.isArray(command) && command[0] && command.every(part => typeof part === 'string')) {
        return command;
    }
    throw new Error('reloadCommand does not run in a shell. Write it in the settings file as a list of a program and its arguments, for example ["docker", "restart", "traefik"]');
}

export class TraefikInstaller implements CertInstaller {
    readonly name = 'traefik';
    private certFile: string;
    private keyFile: string;
    private reloadCommand: string[] | null;
    private groupReadableKey: boolean;

    constructor(certFile: string, keyFile: string, reloadCommand?: string | string[], groupReadableKey = false) {
        this.certFile = certFile;
        this.keyFile = keyFile;
        this.reloadCommand = parseReloadCommand(reloadCommand);
        this.groupReadableKey = groupReadableKey;
    }

    async install(domain: string, files: CertFiles): Promise<{ success: boolean; message: string }> {
        try {
            // Write cert (fullchain) and key
            fs.mkdirSync(path.dirname(this.certFile), { recursive: true });
            fs.mkdirSync(path.dirname(this.keyFile), { recursive: true });
            const closed = replaceFiles([
                { path: this.certFile, content: files.fullchain },
                { path: this.keyFile, content: files.key, secret: true, groupReadable: this.groupReadableKey },
            ]);

            // Reload Traefik if command provided
            if (this.reloadCommand) {
                const [program, ...args] = this.reloadCommand;
                execFileSync(program, args, { timeout: 10000 });
            }

            const message = `Certificate written to ${this.certFile} and ${this.keyFile}${this.reloadCommand ? ' (Traefik reloaded)' : ' (Traefik auto-detects file changes)'}`;
            return { success: true, message: withClosedKeys(message, closed, this.groupReadableKey) };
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
            const out = execFileSync(
                'openssl',
                ['x509', '-in', this.certFile, '-noout', '-subject', '-enddate', '-startdate', '-serial', '-ext', 'subjectAltName'],
                { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }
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
