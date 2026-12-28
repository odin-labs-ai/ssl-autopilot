import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { TraefikInstaller } from '../dist/installers/traefik.js';

const OUTPUT = `subject=CN = example.test
notAfter=Jan  1 00:00:00 2040 GMT
notBefore=Jan  1 00:00:00 2030 GMT
serial=0A1B
X509v3 Subject Alternative Name:
    DNS:example.test, DNS:www.example.test
`;

/** Puts a fake openssl first in PATH; it records its arguments, one per line */
function setup(t, exitCode = 0) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'installers-'));
    const bin = path.join(root, 'bin');
    const args = path.join(root, 'args');
    const marker = path.join(root, 'marker');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(root, 'output'), OUTPUT);
    fs.writeFileSync(
        path.join(bin, 'openssl'),
        `#!/bin/sh\nprintf '%s\\n' "$@" > '${args}'\ncat '${path.join(root, 'output')}'\nexit ${exitCode}\n`,
        { mode: 0o755 },
    );
    const oldPath = process.env.PATH;
    process.env.PATH = `${bin}${path.delimiter}${oldPath}`;
    process.env.INSTALLERS_TEST_MARKER = marker;
    t.after(() => {
        process.env.PATH = oldPath;
        delete process.env.INSTALLERS_TEST_MARKER;
        fs.rmSync(root, { recursive: true, force: true });
    });
    return { root, args, marker };
}

for (const name of [
    'plain.pem',
    'with space.pem',
    'a$(touch $INSTALLERS_TEST_MARKER).pem',
    'a`touch $INSTALLERS_TEST_MARKER`.pem',
    'a"; touch $INSTALLERS_TEST_MARKER; ".pem',
]) {
    test(`traefik: checkCurrent gives openssl the path as it is: ${name}`, async t => {
        const { root, args, marker } = setup(t);
        const certFile = path.join(root, name);
        fs.writeFileSync(certFile, 'cert');

        const info = await new TraefikInstaller(certFile, path.join(root, 'key')).checkCurrent('other.test');

        assert.equal(fs.existsSync(marker), false, 'the path ran as a command');
        assert.deepEqual(fs.readFileSync(args, 'utf8').trimEnd().split('\n'), [
            'x509', '-in', certFile, '-noout', '-subject', '-enddate', '-startdate', '-serial', '-ext', 'subjectAltName',
        ]);
        const { daysRemaining, ...rest } = info;
        assert.equal(Number.isInteger(daysRemaining), true);
        assert.deepEqual(rest, {
            domain: 'example.test',
            issuer: 'file-based',
            notBefore: new Date('2030-01-01T00:00:00Z'),
            notAfter: new Date('2040-01-01T00:00:00Z'),
            altNames: ['example.test', 'www.example.test'],
            serialNumber: '0A1B',
        });
    });
}

test('traefik: checkCurrent gives null when openssl fails', async t => {
    const { root } = setup(t, 1);
    const certFile = path.join(root, 'cert.pem');
    fs.writeFileSync(certFile, 'cert');
    assert.equal(await new TraefikInstaller(certFile, path.join(root, 'key')).checkCurrent('example.test'), null);
});

/** A program that writes its arguments, one per line, to `args` */
function reloader(root) {
    const program = path.join(root, 'reload');
    const args = path.join(root, 'reload-args');
    fs.writeFileSync(program, `#!/bin/sh\nprintf '%s\\n' "$@" > '${args}'\n`, { mode: 0o755 });
    return { program, args };
}

const CERT = { key: 'key', cert: 'cert', fullchain: 'full', cabundle: 'chain' };
const traefik = (root, reload) => new TraefikInstaller(path.join(root, 'c.pem'), path.join(root, 'k.pem'), reload);

test('traefik: a reload command as text is split on spaces', async t => {
    const { root } = setup(t);
    const { program, args } = reloader(root);
    const result = await traefik(root, `${program} restart  my-traefik`).install('example.test', CERT);
    assert.equal(result.success, true, result.message);
    assert.equal(fs.readFileSync(args, 'utf8'), 'restart\nmy-traefik\n');
});

test('traefik: a reload command as a list is passed on unchanged, without a shell', async t => {
    const { root, marker } = setup(t);
    const { program, args } = reloader(root);
    const odd = ['two words', '$(touch $INSTALLERS_TEST_MARKER)', '; touch $INSTALLERS_TEST_MARKER'];
    const result = await traefik(root, [program, ...odd]).install('example.test', CERT);
    assert.equal(result.success, true, result.message);
    assert.deepEqual(fs.readFileSync(args, 'utf8').trimEnd().split('\n'), odd);
    assert.equal(fs.existsSync(marker), false);
});

for (const command of [
    'true; touch $INSTALLERS_TEST_MARKER', 'true && true', 'true | true', 'echo $HOME', 'echo `id`', 'echo "a b"', "echo 'a'",
    'true > out', 'true\ntrue', 'A=b true', 'echo *', [], [''], ['true', 1], { a: 1 },
]) {
    test(`traefik: refused before anything is written: ${JSON.stringify(command)}`, async t => {
        const { root, marker } = setup(t);
        assert.throws(() => traefik(root, command), /reloadCommand.*list/s);
        assert.equal(fs.existsSync(marker), false);
    });
}

test('traefik: no reload command, also as empty text, is fine', async t => {
    const { root } = setup(t);
    for (const none of [undefined, '', '  ']) {
        assert.match((await traefik(root, none).install('example.test', CERT)).message, /auto-detects/);
    }
});

test('traefik: a reload command that fails is a failed installation', async t => {
    const { root } = setup(t);
    assert.equal((await traefik(root, [path.join(root, 'missing')]).install('example.test', CERT)).success, false);
});
