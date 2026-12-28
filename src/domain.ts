const LABEL = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
const HOSTNAME = new RegExp(`^(?:\\*\\.)?(?:${LABEL}\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`, 'i');

/** Refuses anything that is not a plain host name: a domain becomes part of file paths, DNS names and program arguments. */
export function assertHostname(domain: string): void {
    if (domain.length > 253 || !HOSTNAME.test(domain)) {
        throw new Error(`Not a valid domain name: ${JSON.stringify(domain)}`);
    }
}
