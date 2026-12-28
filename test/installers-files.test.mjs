import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FileInstaller } from '../dist/installers/file.js';
import { TraefikInstaller } from '../dist/installers/traefik.js';

const FILES = { key: 'new key', cert: 'new cert', fullchain: 'new fullchain', cabundle: 'new chain' };
const DOMAIN = 'example.test';

const mode = file => fs.statSync(file).mode & 0o777;

function setup(t) {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'installers-')));
    const oldUmask = process.umask(0o022);
    t.after(() => {
        process.umask(oldUmask);
        fs.rmSync(root, { recursive: true, force: true });
    });
    return root;
}

const KINDS = {
    file: root => {
        const dir = path.join(root, DOMAIN);
        return {
            installer: new FileInstaller(root),
            dir,
            key: path.join(dir, 'privkey.pem'),
            expected: {
                'privkey.pem': FILES.key,
                'cert.pem': FILES.cert,
                'fullchain.pem': FILES.fullchain,
                'chain.pem': FILES.cabundle,
            },
        };
    },
    traefik: root => {
        const dir = path.join(root, 'traefik');
        const key = path.join(dir, 'site.key');
        return {
            installer: new TraefikInstaller(path.join(dir, 'site.crt'), key),
            dir,
            key,
            expected: { 'site.crt': FILES.fullchain, 'site.key': FILES.key },
        };
    },
};

function writeOldFiles({ dir, expected }) {
    fs.mkdirSync(dir, { recursive: true });
    for (const name of Object.keys(expected)) {
        fs.writeFileSync(path.join(dir, name), `old ${name}`, { mode: 0o644 });
    }
}

function contents(dir) {
    return Object.fromEntries(fs.readdirSync(dir).sort().map(name => [name, fs.readFileSync(path.join(dir, name), 'utf8')]));
}

const sorted = object => Object.fromEntries(Object.entries(object).sort(([a], [b]) => (a < b ? -1 : 1)));

for (const [kind, create] of Object.entries(KINDS)) {
    test(`${kind}: a new key file has mode 0600`, async t => {
        const c = create(setup(t));
        assert.equal((await c.installer.install(DOMAIN, FILES)).success, true);
        assert.deepEqual(contents(c.dir), sorted(c.expected));
        assert.equal(mode(c.key), 0o600);
    });

    test(`${kind}: a readable old key file becomes 0600, the folder keeps its mode`, async t => {
        const c = create(setup(t));
        writeOldFiles(c);
        fs.chmodSync(c.dir, 0o755);
        assert.equal((await c.installer.install(DOMAIN, FILES)).success, true);
        assert.equal(fs.readFileSync(c.key, 'utf8'), FILES.key);
        assert.equal(mode(c.key), 0o600);
        assert.equal(mode(c.dir), 0o755);
    });

    test(`${kind}: the key is 0600 as soon as it is written`, async t => {
        const c = create(setup(t));
        writeOldFiles(c);
        const write = fs.writeFileSync;
        const modes = [];
        t.mock.method(fs, 'writeFileSync', (file, data, options) => {
            write(file, data, options);
            if (data === FILES.key) modes.push(mode(file));
        });
        await c.installer.install(DOMAIN, FILES);
        assert.deepEqual(modes, [0o600]);
    });

    test(`${kind}: all files are written in the same folder before the first rename`, async t => {
        const c = create(setup(t));
        writeOldFiles(c);
        const write = fs.writeFileSync;
        const rename = fs.renameSync;
        const events = [];
        t.mock.method(fs, 'writeFileSync', (file, data, options) => {
            write(file, data, options);
            events.push('write');
        });
        t.mock.method(fs, 'renameSync', (from, to) => {
            assert.equal(path.dirname(from), path.dirname(to));
            rename(from, to);
            events.push('rename');
        });
        assert.equal((await c.installer.install(DOMAIN, FILES)).success, true);
        const count = Object.keys(c.expected).length;
        assert.deepEqual(events, [...Array(count).fill('write'), ...Array(count).fill('rename')]);
        assert.deepEqual(contents(c.dir), sorted(c.expected));
    });

    for (let failing = 1; failing <= Object.keys(create('/unused').expected).length; failing++) {
        test(`${kind}: a full disk at file ${failing} leaves the old files and no temporary files`, async t => {
            const c = create(setup(t));
            writeOldFiles(c);
            const before = contents(c.dir);
            const write = fs.writeFileSync;
            let calls = 0;
            t.mock.method(fs, 'writeFileSync', (file, data, options) => {
                if (++calls < failing) return write(file, data, options);
                write(file, data.slice(0, 3), options);
                throw new Error('ENOSPC: no space left on device');
            });
            const result = await c.installer.install(DOMAIN, FILES).catch(() => ({ success: false }));
            assert.equal(result.success, false);
            assert.deepEqual(contents(c.dir), before);
        });
    }

    test(`${kind}: a failing first rename leaves the old files and no temporary files`, async t => {
        const c = create(setup(t));
        writeOldFiles(c);
        const before = contents(c.dir);
        t.mock.method(fs, 'renameSync', () => {
            throw new Error('EPERM: operation not permitted');
        });
        const result = await c.installer.install(DOMAIN, FILES);
        assert.equal(result.success, false);
        assert.match(result.message, /EPERM/);
        assert.deepEqual(contents(c.dir), before);
    });
}

test('file: a folder in the place of the last file leaves the other old files', async t => {
    const c = KINDS.file(setup(t));
    writeOldFiles(c);
    const last = path.join(c.dir, 'chain.pem');
    fs.rmSync(last);
    fs.mkdirSync(last);
    const names = fs.readdirSync(c.dir).sort();
    const result = await c.installer.install(DOMAIN, FILES).catch(() => ({ success: false }));
    assert.equal(result.success, false);
    assert.equal(fs.readFileSync(c.key, 'utf8'), 'old privkey.pem');
    assert.deepEqual(fs.readdirSync(c.dir).sort(), names);
});

test('traefik: a certificate keeps its mode and its symlink', async t => {
    const root = setup(t);
    const real = path.join(root, 'real.crt');
    const link = path.join(root, 'link.crt');
    fs.writeFileSync(real, 'old');
    fs.chmodSync(real, 0o640);
    fs.symlinkSync(real, link);
    const result = await new TraefikInstaller(link, path.join(root, 'site.key')).install(DOMAIN, FILES);
    assert.equal(result.success, true);
    assert.equal(fs.lstatSync(link).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(real, 'utf8'), FILES.fullchain);
    assert.equal(mode(real), 0o640);
});

test('file: install answers success false when it cannot write', async t => {
    const root = setup(t);
    const notAFolder = path.join(root, 'plain-file');
    fs.writeFileSync(notAFolder, 'x');
    const result = await new FileInstaller(notAFolder).install(DOMAIN, FILES);
    assert.equal(result.success, false);
    assert.match(result.message, /^Failed to install: .+/);
});

const GROUP_KINDS = {
    file: (root, shared) => new FileInstaller(root, shared),
    traefik: (root, shared) => new TraefikInstaller(
        path.join(root, DOMAIN, 'cert.pem'), path.join(root, DOMAIN, 'privkey.pem'), undefined, shared),
};

for (const [kind, create] of Object.entries(GROUP_KINDS)) {
    const oldKey = (root, bits) => {
        const key = path.join(root, DOMAIN, 'privkey.pem');
        fs.mkdirSync(path.dirname(key));
        fs.writeFileSync(key, 'old');
        fs.chmodSync(key, bits);
        return key;
    };

    test(`${kind}: groupReadableKey gives the group read access and nobody else anything`, async t => {
        const root = setup(t);
        const key = oldKey(root, 0o644);
        const { gid } = fs.statSync(key);
        assert.equal((await create(root, true).install(DOMAIN, FILES)).success, true);
        assert.equal(mode(key), 0o640);
        assert.equal(fs.statSync(key).gid, gid);
        fs.rmSync(key);
        await create(root, true).install(DOMAIN, FILES);
        assert.equal(mode(key), 0o640);
    });

    test(`${kind}: closing a key that others could read is reported with the setting that shares it`, async t => {
        const root = setup(t);
        const key = oldKey(root, 0o640);
        const { success, message } = await create(root).install(DOMAIN, FILES);
        assert.equal(success, true);
        assert.equal(mode(key), 0o600);
        assert.ok(message.includes(key) && message.includes('groupReadableKey'), message);
        assert.doesNotMatch((await create(root).install(DOMAIN, FILES)).message, /groupReadableKey/);
    });
}

test('a file that cannot be replaced because it is a mount point is written in place, a key closed first', async t => {
    const c = KINDS.traefik(setup(t));
    writeOldFiles(c);
    const inode = fs.statSync(c.key).ino;
    const rename = fs.renameSync;
    const write = fs.writeFileSync;
    const modes = [];
    t.mock.method(fs, 'renameSync', (from, to) => {
        if (to === c.key) throw Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' });
        rename(from, to);
    });
    t.mock.method(fs, 'writeFileSync', (file, data, options) => {
        if (file === c.key) modes.push(mode(file));
        write(file, data, options);
    });
    const result = await c.installer.install(DOMAIN, FILES);
    assert.equal(result.success, true, result.message);
    assert.deepEqual(contents(c.dir), sorted(c.expected));
    assert.deepEqual(modes, [0o600]);
    assert.equal(mode(c.key), 0o600);
    assert.equal(fs.statSync(c.key).ino, inode);
});
