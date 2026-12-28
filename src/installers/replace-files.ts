import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';

export interface NewFile {
    path: string;
    content: string;
    /** Only the owner may read and write the file (mode 0600) */
    secret?: boolean;
    /** With `secret`: the group of the file may read it as well (mode 0640) */
    groupReadable?: boolean;
}

/**
 * Writes every file completely under a temporary name in its own folder, then renames them all into place.
 * Each rename is atomic, the series is not: a stop between two renames leaves a mix of new and old files.
 * Returns a message for every secret file that more users could read before.
 */
export function replaceFiles(files: NewFile[]): string[] {
    const pending: Array<{ tmp: string; target: string; content: string; mode?: number }> = [];
    const closed: string[] = [];
    try {
        for (const file of files) {
            // Follow a symlink, so that the link stays and the file behind it is replaced
            const target = fs.existsSync(file.path) ? fs.realpathSync(file.path) : file.path;
            const old = fs.statSync(target, { throwIfNoEntry: false });
            if (old && !old.isFile()) throw new Error(`${target} is not a regular file`);

            const secretMode = file.groupReadable ? 0o640 : 0o600;
            const mode = file.secret ? secretMode : old && old.mode & 0o777;
            const tmp = path.join(path.dirname(target), `.${randomUUID()}.tmp`);
            pending.push({ tmp, target, content: file.content, mode });
            fs.writeFileSync(tmp, file.content, { mode: file.secret ? 0o600 : 0o666, flag: 'wx', flush: true });

            if (old) {
                // Keep the owner, so that a service running as another user can still read its files
                const created = fs.statSync(tmp);
                if (created.uid !== old.uid || created.gid !== old.gid) fs.chownSync(tmp, old.uid, old.gid);
                if (file.secret && old.mode & 0o077 & ~secretMode) {
                    closed.push(`${target} was open to other users (mode ${(old.mode & 0o777).toString(8)}) and now has mode ${secretMode.toString(8)}.`);
                }
            }
            // After the change of owner: the group gets access only when it is the right group
            if (mode !== undefined) fs.chmodSync(tmp, mode);
        }
        for (const { tmp, target, content, mode } of pending) {
            try {
                fs.renameSync(tmp, target);
            } catch (e) {
                // A file that is a mount point itself (a single file mounted into a container) can only be written in place
                if ((e as NodeJS.ErrnoException).code !== 'EBUSY') throw e;
                if (mode !== undefined) fs.chmodSync(target, mode);
                fs.writeFileSync(target, content, { flush: true });
                fs.rmSync(tmp, { force: true });
            }
        }
        return closed;
    } catch (e) {
        for (const { tmp } of pending) {
            try {
                fs.rmSync(tmp, { force: true });
            } catch {
                // The first error is the one to report
            }
        }
        throw e;
    }
}

/** The message of an installer, with a hint for a service that reads the key through its group. */
export function withClosedKeys(message: string, closed: string[], groupReadable: boolean): string {
    if (!closed.length) return message;
    const hint = groupReadable ? '' : ' If your web server reads the key through its group, set "groupReadableKey": true for this installer in the settings file.';
    return `${message}. Note: ${closed.join(' ')}${hint}`;
}
