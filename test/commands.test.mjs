import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const root = path.resolve(import.meta.dirname, '..');
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'ssl-autopilot-'));
process.env.HOME = home; // config.js reads it when it is loaded, so before the imports
test.after(() => fs.rmSync(home, { recursive: true, force: true }));

const { addDomain } = await import('../dist/config.js');
const { getLiveCertInfo } = await import('../dist/live.js');
const { renewDomain } = await import('../dist/renew.js');
const { obtainCertificate } = await import('../dist/acme/client.js');

const configFile = path.join(home, '.ssl-autopilot', 'config.json');
const mode = file => fs.statSync(file).mode & 0o777;
const files = { key: 'KEY', cert: 'CERT', fullchain: 'FULL', cabundle: 'CA' };
const domain = (name, extra = {}) => ({
    domain: name, contact: 'mailto:a@example.com', dns: { provider: 'cloudflare', apiToken: 'token' },
    installer: { type: 'file', certDir: path.join(home, 'certs') }, ...extra,
});
const cli = (args, input = '') => spawnSync(process.execPath, [path.join(root, 'dist/cli.js'), ...args], {
    input, encoding: 'utf8', timeout: 20000, env: { ...process.env, HOME: home },
});
/** Starts the MCP server and calls tools; the answers are numbered from 2, 1 is the start */
function tools(...calls) {
    const call = (id, method, params) => JSON.stringify({ jsonrpc: '2.0', id, method, params });
    const run = cli([], [
        call(1, 'initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } }),
        JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
        ...calls.map(([name, args], i) => call(i + 2, 'tools/call', { name, arguments: args })), ''].join('\n'));
    return Object.fromEntries(run.stdout.trim().split('\n').map(line => JSON.parse(line)).map(a => [a.id, a.result]));
}
const BAD = ['example.com; touch PWNED #', '$(touch PWNED).com', 'a`touch PWNED`.com', '../../outside', '-connect', 'example.com\n', 'localhost', ''];

test('a name that is not a domain is refused before any program starts', () => {
    const cwd = process.cwd();
    process.chdir(home);
    try {
        for (const bad of BAD) {
            assert.throws(() => getLiveCertInfo(bad), /Not a valid domain name/, JSON.stringify(bad));
            assert.throws(() => addDomain(domain(bad)), /Not a valid domain name/);
            assert.throws(() => addDomain(domain('example.com', { altNames: [bad] })), /Not a valid domain name/);
        }
        assert.equal(fs.existsSync('PWNED'), false);
        assert.equal(fs.existsSync(configFile), false);
    } finally {
        process.chdir(cwd);
    }
});

test('ordinary, wildcard and underscore names are accepted', () => {
    addDomain(domain('example.com', { altNames: ['*.example.com', 'a-b.example.co.uk', 'xn--bcher-kva.example', '_x.example.com'] }));
    assert.equal(JSON.parse(fs.readFileSync(configFile)).domains.length, 1);
});

test('the DNS lookup passes the name as one argument, without a shell', async () => {
    const bin = fs.mkdtempSync(path.join(home, 'bin-'));
    const seen = path.join(bin, 'seen');
    fs.writeFileSync(path.join(bin, 'nslookup'), `#!/bin/sh\nfor a in "$@"; do echo "$a" >> '${seen}'; done\necho 'text = "v"'\n`, { mode: 0o755 });
    const oldPath = process.env.PATH;
    process.env.PATH = `${bin}:${oldPath}`;
    const { default: acme } = await import('acme-client');
    const old = acme.Client;
    acme.Client = class {
        async createAccount() {}
        async createOrder() { return {}; }
        async getAuthorizations() { return [{ identifier: { value: 'x.com; touch PWNED #' }, challenges: [{ type: 'dns-01' }] }]; }
        async getChallengeKeyAuthorization() { return 'v'; }
        async completeChallenge() { throw new Error('far enough'); }
    };
    try {
        await assert.rejects(obtainCertificate(domain('x.com; touch PWNED #'), { async setTxtRecord() {}, async removeTxtRecord() {} },
            { environment: 'staging', log() {}, sleep: async () => {} }), /far enough/);
    } finally {
        acme.Client = old;
        process.env.PATH = oldPath;
    }
    assert.deepEqual(fs.readFileSync(seen, 'utf8').split('\n').slice(0, 3), ['-type=TXT', '_acme-challenge.x.com; touch PWNED #.', '8.8.8.8']);
});

test('the settings file with the API keys is only for its owner, also when it was open before', () => {
    fs.chmodSync(configFile, 0o644);
    addDomain(domain('example.com'));
    assert.equal(mode(configFile), 0o600);
});

test('the backup of the private key is only for its owner', async () => {
    const message = await renewDomain(domain('example.com'), { force: true, log() {}, obtain: async () => files });
    assert.match(message, /written/);
    const dir = path.join(home, '.ssl-autopilot', 'backups', 'example.com');
    const [stamp] = fs.readdirSync(dir);
    assert.equal(mode(path.join(dir, stamp)), 0o700);
    assert.equal(mode(path.join(dir, stamp, 'privkey.pem')), 0o600);
    assert.equal(fs.readFileSync(path.join(dir, stamp, 'privkey.pem'), 'utf8'), 'KEY');
});

test('alternate names from the settings file are checked before anything starts', async () => {
    for (const bad of BAD) {
        let asked = false;
        const obtain = async () => { asked = true; return files; };
        const cfg = domain('example.com', { altNames: ['www.example.com', bad] });
        await assert.rejects(renewDomain(cfg, { force: true, log() {}, obtain }), /Not a valid domain name/, JSON.stringify(bad));
        assert.equal(asked, false);
    }
});

const base = path.dirname(configFile);
const oldBackup = path.join(base, 'backups', 'old.example.com', '2026-01-01');

/** Puts settings and a backup there the way version 1.0.0 did */
function openFiles() {
    fs.mkdirSync(oldBackup, { recursive: true });
    fs.writeFileSync(path.join(oldBackup, 'privkey.pem'), 'OLD KEY');
    fs.writeFileSync(configFile, JSON.stringify({ domains: [] }));
    fs.chmodSync(base, 0o775);
    fs.chmodSync(path.join(base, 'backups'), 0o755);
    fs.chmodSync(oldBackup, 0o755);
    fs.chmodSync(path.join(oldBackup, 'privkey.pem'), 0o644);
    fs.chmodSync(configFile, 0o644);
}

function assertClosed() {
    assert.equal(mode(configFile), 0o600);
    assert.equal(mode(path.join(oldBackup, 'privkey.pem')), 0o600);
    assert.equal(mode(oldBackup), 0o700);
    assert.equal(mode(path.join(base, 'backups')), 0o700);
    assert.equal(mode(base), 0o755); // certificates may be served from a folder in here
    assert.equal(fs.readFileSync(path.join(oldBackup, 'privkey.pem'), 'utf8'), 'OLD KEY');
}

for (const [name, args] of [['a command', ['list']], ['the MCP server', []]]) {
    test(`existing settings and backup keys are closed when ${name} starts, with a message`, () => {
        openFiles();
        const run = cli(args);
        assertClosed();
        assert.ok(run.stderr.includes(configFile) && run.stderr.includes(path.join(oldBackup, 'privkey.pem')), run.stderr);
        assert.match(run.stderr, /only for its owner/);
        assert.doesNotMatch(run.stdout, /only for its owner/);
        assert.equal(cli(args).stderr, '');
    });
}

test('existing settings and backup keys are closed at a renewal, with a message', async () => {
    openFiles();
    const lines = [];
    await renewDomain(domain('example.com'), { force: true, log: line => lines.push(line), obtain: async () => files });
    assertClosed();
    assert.ok(lines.some(line => line.includes(configFile) && line.includes('only for its owner')), lines.join('\n'));
});

test('a link in the backups is not followed', () => {
    openFiles();
    const outside = path.join(home, 'outside');
    fs.mkdirSync(outside, { recursive: true });
    fs.writeFileSync(path.join(outside, 'privkey.pem'), 'x');
    fs.chmodSync(outside, 0o755);
    fs.chmodSync(path.join(outside, 'privkey.pem'), 0o644);
    fs.symlinkSync(outside, path.join(base, 'backups', 'link'));
    fs.symlinkSync(path.join(outside, 'privkey.pem'), path.join(base, 'backups', 'privkey.pem'));
    cli(['list']);
    assert.equal(mode(outside), 0o755);
    assert.equal(mode(path.join(outside, 'privkey.pem')), 0o644);
});

test('an installation that fails is an error for every caller', async () => {
    fs.writeFileSync(path.join(home, 'a-file'), '');
    const broken = domain('example.com', { installer: { type: 'file', certDir: path.join(home, 'a-file') } });
    await assert.rejects(renewDomain(broken, { force: true, log() {}, obtain: async () => files }), /Failed to install/);
});

test('renew-all tries every domain and ends with an error when one failed', () => {
    const bad = name => domain(name, { dns: { provider: 'none' } }); // fails before any network is used
    fs.writeFileSync(configFile, JSON.stringify({ domains: [bad('one.example.com'), bad('two.example.com')] }));
    const run = cli(['renew-all']);
    assert.match(run.stderr, /Failed to renew one\.example\.com[^]*Failed to renew two\.example\.com[^]*2 of 2 domains failed/);
    assert.equal(run.status, 1);
});

test('without a command it is the MCP server of the README; a failed renewal is marked as an error there', () => {
    const answers = tools(['ssl_renew', { domain: 'one.example.com' }], ['ssl_status', { domain: 'x.com; echo PWNED #' }]);
    assert.equal(answers[1].serverInfo.name, 'ssl-autopilot');
    assert.equal(answers[2].isError, true);
    assert.equal(answers[3].isError, true);
    assert.match(answers[3].content[0].text, /Not a valid domain name/);
    assert.match(cli(['--help']).stdout, /Usage:/);
});

const configure = (extra = {}) => ['ssl_configure', {
    domain: 'example.com', contact: 'a@example.com', dnsProvider: 'cloudflare', dnsApiKey: 'token',
    installerType: 'traefik', installerCertFile: '/certs/a.crt', installerKeyFile: '/certs/a.key', ...extra,
}];
const saved = () => JSON.parse(fs.readFileSync(configFile, 'utf8')).domains.find(d => d.domain === 'example.com');

test('a caller of ssl_configure cannot set the reload command', () => {
    fs.rmSync(configFile, { force: true });
    for (const extra of [{}, { installerType: 'file' }]) {
        const { 2: answer } = tools(configure({ ...extra, installerReloadCmd: 'touch PWNED' }));
        assert.equal(answer.isError, true);
        assert.match(answer.content[0].text, /config\.json/);
        assert.equal(fs.existsSync(configFile), false);
    }
    tools(configure({ reloadCommand: 'touch PWNED', groupReadableKey: true }));
    assert.equal('reloadCommand' in saved().installer, false);
    assert.equal('groupReadableKey' in saved().installer, false);
});

test('ssl_configure keeps what the owner wrote in the settings file, for the same files only', () => {
    const installer = { type: 'traefik', certFile: '/certs/a.crt', keyFile: '/certs/a.key', reloadCommand: ['docker', 'restart', 'x'], groupReadableKey: true };
    fs.writeFileSync(configFile, JSON.stringify({ domains: [domain('example.com', { installer })] }), { mode: 0o600 });
    tools(configure({ renewBeforeDays: 20 }));
    assert.equal(saved().renewBeforeDays, 20);
    assert.deepEqual(saved().installer, installer);

    const { 2: answer } = tools(configure({ installerKeyFile: '/elsewhere/a.key' }));
    assert.deepEqual(saved().installer, { type: 'traefik', certFile: '/certs/a.crt', keyFile: '/elsewhere/a.key' });
    assert.match(answer.content[0].text, /reloadCommand, groupReadableKey/);
});

test('the README and the help never name a package of the npm registry', () => {
    const texts = [fs.readFileSync(path.join(root, 'README.md'), 'utf8'), cli(['--help']).stdout];
    for (const text of texts) {
        assert.doesNotMatch(text, /npx|npm (?:install|i|exec)\b/);
    }
    const { version, private: isPrivate } = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    assert.ok(texts[0].includes(`git clone --branch v${version} https://github.com/odin-labs-ai/ssl-autopilot.git\n`));
    assert.equal(isPrivate, true);
    assert.equal(tools()[1].serverInfo.version, version);
});
