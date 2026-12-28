import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CpanelInstaller } from '../dist/installers/cpanel.js';

const TOKEN = 'TOKEN-abc-123';
const KEY_LINE = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC';
const FILES = {
    key: `-----BEGIN PRIVATE KEY-----\n${KEY_LINE}\n-----END PRIVATE KEY-----\n`,
    cert: 'cert',
    fullchain: 'fullchain',
    cabundle: 'chain',
};

async function install(t, answer) {
    t.mock.method(globalThis, 'fetch', async () => answer());
    const result = await new CpanelInstaller('cpanel.test', 'user', TOKEN).install('example.test', FILES);
    assert.ok(!result.message.includes(TOKEN), 'the message contains the API token');
    assert.ok(!result.message.includes(KEY_LINE), 'the message contains the key');
    return result;
}

const json = (body, status = 200) => () => new Response(JSON.stringify(body), { status });
const html = status => () => new Response('<html>Log in</html>', { status });

test('cpanel: HTTP ok and status 1 is a success', async t => {
    assert.deepEqual(await install(t, json({ status: 1, errors: null, data: { message: 'Installed' } })), {
        success: true,
        message: 'Installed',
    });
});

test('cpanel: HTTP ok and status 1 without data is a success', async t => {
    assert.deepEqual(await install(t, json({ status: 1 })), {
        success: true,
        message: 'Certificate installed for example.test',
    });
});

for (const [name, answer, message] of [
    ['status 0 without errors', json({ status: 0 }), /HTTP 200/],
    ['no status', json({}), /HTTP 200/],
    ['status "1" as text', json({ status: '1' }), /HTTP 200/],
    ['JSON null', json(null), /HTTP 200/],
    ['status 1 with HTTP 500', json({ status: 1 }, 500), /HTTP 500/],
    ['HTTP 403 with errors', json({ status: 0, errors: ['Access denied'] }, 403), /HTTP 403.*Access denied/],
    ['status 0 with errors', json({ status: 0, errors: ['Bad cert', 'Bad chain'] }), /^Bad cert, Bad chain$/],
    ['a login page with HTTP 200', html(200), /HTTP 200/],
    ['a login page with HTTP 401', html(401), /HTTP 401/],
    ['errors that quote the token and the key', json({ status: 0, errors: [`Refused ${TOKEN} ${FILES.key}`, KEY_LINE] }), /Refused/],
]) {
    test(`cpanel: ${name} is a failure`, async t => {
        const result = await install(t, answer);
        assert.equal(result.success, false);
        assert.match(result.message, message);
    });
}

test('cpanel: a request that fails is a failure without the token', async t => {
    const result = await install(t, () => {
        throw new TypeError(`fetch failed for ${TOKEN}`, { cause: new Error('connect ECONNREFUSED') });
    });
    assert.equal(result.success, false);
    assert.match(result.message, /fetch failed.*ECONNREFUSED/);
});
