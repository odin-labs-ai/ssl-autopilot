import fs from 'fs';
import path from 'path';
import type { CertFiles, CertInstaller } from '../types.js';
import { replaceFiles, withClosedKeys } from './replace-files.js';

/** Simple file-based installer — writes cert files to a directory */
export class FileInstaller implements CertInstaller {
    readonly name = 'file';
    private certDir: string;
    private groupReadableKey: boolean;

    constructor(certDir: string, groupReadableKey = false) {
        this.certDir = certDir;
        this.groupReadableKey = groupReadableKey;
    }

    async install(domain: string, files: CertFiles): Promise<{ success: boolean; message: string }> {
        try {
            const dir = path.join(this.certDir, domain);
            fs.mkdirSync(dir, { recursive: true });
            const closed = replaceFiles([
                { path: path.join(dir, 'privkey.pem'), content: files.key, secret: true, groupReadable: this.groupReadableKey },
                { path: path.join(dir, 'cert.pem'), content: files.cert },
                { path: path.join(dir, 'fullchain.pem'), content: files.fullchain },
                { path: path.join(dir, 'chain.pem'), content: files.cabundle },
            ]);
            return { success: true, message: withClosedKeys(`Certificates written to ${dir}`, closed, this.groupReadableKey) };
        } catch (e) {
            return {
                success: false,
                message: `Failed to install: ${e instanceof Error ? e.message : String(e)}`,
            };
        }
    }
}
