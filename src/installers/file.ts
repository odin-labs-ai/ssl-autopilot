import fs from 'fs';
import path from 'path';
import type { CertFiles, CertInstaller } from '../types.js';

/** Simple file-based installer — writes cert files to a directory */
export class FileInstaller implements CertInstaller {
    readonly name = 'file';
    private certDir: string;

    constructor(certDir: string) {
        this.certDir = certDir;
    }

    async install(domain: string, files: CertFiles): Promise<{ success: boolean; message: string }> {
        const dir = path.join(this.certDir, domain);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'privkey.pem'), files.key);
        fs.writeFileSync(path.join(dir, 'cert.pem'), files.cert);
        fs.writeFileSync(path.join(dir, 'fullchain.pem'), files.fullchain);
        fs.writeFileSync(path.join(dir, 'chain.pem'), files.cabundle);
        return { success: true, message: `Certificates written to ${dir}` };
    }
}
