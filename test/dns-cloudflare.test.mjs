import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { CloudflareDnsProvider } from '../dist/dns/cloudflare.js';

const realFetch = globalThis.fetch;
afterEach(() => {
    globalThis.fetch = realFetch;
});

const NAME = '_acme-challenge.example.com';
const failure = status => Response.json(
    { success: false, result: null, errors: [{ message: 'refused by test' }] },
    { status },
);

/** A small Cloudflare zone in memory; `override` may answer a method itself. */
function fakeCloudflare(contents, override = {}) {
    let nextId = 1;
    const zone = { records: [], methods: [] };
    const add = (name, content) => zone.records.push({ id: `r${nextId++}`, type: 'TXT', name, content });
    contents.forEach(content => add(NAME, content));

    globalThis.fetch = async (input, init = {}) => {
        const url = new URL(input);
        const method = init.method ?? 'GET';
        const base = '/client/v4/zones/zone1/dns_records';
        assert.equal(url.host, 'api.cloudflare.com');
        assert.ok(url.pathname.startsWith(base), `unexpected request: ${method} ${url}`);
        zone.methods.push(method);
        if (override[method]) return override[method]();

        if (method === 'GET') {
            const result = zone.records.filter(r => r.name === url.searchParams.get('name'));
            return Response.json({ success: true, errors: [], result });
        }
        if (method === 'DELETE') {
            const id = url.pathname.slice(base.length + 1);
            zone.records = zone.records.filter(r => r.id !== id);
            return Response.json({ result: { id } });
        }
        assert.equal(method, 'POST');
        const { name, content } = JSON.parse(init.body);
        add(name, content);
        return Response.json({ success: true, errors: [], result: {} });
    };
    return zone;
}

const provider = () => new CloudflareDnsProvider('token', 'zone1');
const contentsOf = zone => zone.records.map(r => r.content);

test('Cloudflare: new values are added next to the ones that are there', async () => {
    const zone = fakeCloudflare(['other', '"two"']);
    await provider().setTxtRecord('example.com', '_acme-challenge', ['one', 'two']);

    assert.deepEqual(contentsOf(zone), ['other', '"two"', 'one']);
});

test('Cloudflare: a single string is still accepted', async () => {
    const zone = fakeCloudflare([]);
    await provider().setTxtRecord('example.com', '_acme-challenge', 'one');

    assert.deepEqual(contentsOf(zone), ['one']);
});

test('Cloudflare: removing deletes only the given values, quoted or not, and succeeds when there is none', async () => {
    const zone = fakeCloudflare(['one', 'other', '"two"']);
    await provider().removeTxtRecord('example.com', '_acme-challenge', ['one', 'two']);
    assert.deepEqual(contentsOf(zone), ['other']);

    await provider().removeTxtRecord('example.com', '_acme-challenge', ['one', 'two']);
    assert.deepEqual(zone.methods, ['GET', 'DELETE', 'DELETE', 'GET']);
});

for (const status of [200, 403]) {
    test(`Cloudflare: a failed listing is an error (HTTP ${status})`, async () => {
        const zone = fakeCloudflare(['old'], { GET: () => failure(status) });

        await assert.rejects(provider().removeTxtRecord('example.com', '_acme-challenge', 'old'), /refused by test/);
        await assert.rejects(provider().setTxtRecord('example.com', '_acme-challenge', 'one'), /refused by test/);
        assert.deepEqual(zone.methods, ['GET', 'GET']);
    });

    test(`Cloudflare: a failed delete is an error (HTTP ${status})`, async () => {
        const zone = fakeCloudflare(['old'], { DELETE: () => failure(status) });

        await assert.rejects(provider().removeTxtRecord('example.com', '_acme-challenge', 'old'), /refused by test/);
        assert.deepEqual(contentsOf(zone), ['old']);
    });
}

test('Cloudflare: a failure answer that is not JSON is an error with its status', async () => {
    fakeCloudflare(['old'], { DELETE: () => new Response('<html>bad gateway</html>', { status: 502 }) });

    await assert.rejects(provider().removeTxtRecord('example.com', '_acme-challenge', 'old'), /502/);
});
