import { test } from 'node:test';
import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import acme from 'acme-client';
import { obtainCertificate } from '../dist/acme/client.js';

const ZONE = 'example.com';
const APEX = '_acme-challenge';
const WWW = '_acme-challenge.www';
const LEAF = '-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n';
const CA = '-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n';

const valueFor = domain => `value-for-${domain}`;

function replace(t, object, key, value) {
    const original = object[key];
    object[key] = value;
    t.after(() => { object[key] = original; });
}

/**
 * Replaces everything that leaves the process or waits. `fail` maps a step name to the error
 * it throws; `answer` overrides what a resolver sees. nslookup and setTimeout are backed by
 * the same fakes as the `lookupTxt` and `sleep` options.
 */
function setup(t, { domains, fail = {}, answer }) {
    const world = { records: new Map(), sets: [], removes: [], lookups: [], sleeps: [], logs: [], completed: [] };
    const step = name => { if (fail[name]) throw fail[name]; };

    const lookupTxt = (fqdn, ns) => {
        world.lookups.push(`${fqdn} ${ns}`);
        const name = fqdn.slice(0, -`.${ZONE}`.length);
        return answer ? answer(name, ns, world) : world.records.get(name) ?? [];
    };

    class FakeClient {
        async createAccount() {}

        async createOrder({ identifiers }) {
            this.domains = identifiers.map(i => i.value);
            return { status: 'pending' };
        }

        async getAuthorizations() {
            step('getAuthorizations');
            return this.domains.map(domain => ({
                identifier: { type: 'dns', value: domain.replace(/^\*\./, '') },
                wildcard: domain.startsWith('*.'),
                challenges: [{ type: 'http-01' }, { type: 'dns-01', token: domain }],
            }));
        }

        async getChallengeKeyAuthorization(challenge) {
            return valueFor(challenge.token);
        }

        async completeChallenge(challenge) {
            step('completeChallenge');
            world.completed.push(challenge.token);
        }

        async waitForValidStatus(order) {
            step('waitForValidStatus');
            const present = [...world.records.values()].flat();
            for (const domain of this.domains) {
                assert.ok(present.includes(valueFor(domain)), `no TXT value for ${domain}`);
            }
            return order;
        }

        async finalizeOrder(order) {
            step('finalizeOrder');
            return order;
        }

        async getCertificate() {
            step('getCertificate');
            return LEAF + CA;
        }
    }

    replace(t, acme, 'Client', FakeClient);
    replace(t, acme.crypto, 'createPrivateKey', async () => Buffer.from('ACCOUNT KEY'));
    replace(t, acme.crypto, 'createCsr', async () => {
        step('createCsr');
        return [Buffer.from('KEY'), Buffer.from('CSR')];
    });
    replace(t, globalThis, 'fetch', async url => { throw new Error(`unexpected fetch of ${url}`); });
    replace(t, globalThis, 'setTimeout', (fn, ms) => {
        world.sleeps.push(ms);
        return setImmediate(fn);
    });
    replace(t, childProcess, 'execFileSync', (program, [type, name, ns, ...rest]) => {
        assert.deepEqual([program, type, name.at(-1), rest], ['nslookup', '-type=TXT', '.', []]);
        const fqdn = name.slice(0, -1);
        const lines = lookupTxt(fqdn, ns).map(v => `${fqdn}\ttext = "${v}"\n`);
        return `Server:\t\t${ns}\nAddress:\t${ns}#53\n\nNon-authoritative answer:\n${lines.join('')}`;
    });
    syncBuiltinESMExports();
    t.after(() => syncBuiltinESMExports());

    const provider = {
        name: 'fake',
        async setTxtRecord(zone, name, value) {
            assert.equal(zone, ZONE);
            const values = [value].flat();
            world.sets.push({ name, values });
            world.records.set(name, values);
            step(`set ${name}`);
        },
        async removeTxtRecord(zone, name, value) {
            assert.equal(zone, ZONE);
            assert.deepEqual(value, world.sets.find(set => set.name === name).values, 'only the values of this run');
            world.removes.push(name);
            step(`remove ${name}`);
            world.records.delete(name);
        },
    };
    const config = { domain: domains[0], altNames: domains.slice(1), contact: 'mailto:admin@example.com' };
    const base = { environment: 'staging', log: msg => { world.logs.push(msg); } };
    const fakes = { lookupTxt, sleep: async ms => { world.sleeps.push(ms); } };

    world.run = () => obtainCertificate(config, provider, { ...base, ...fakes });
    world.runWithDefaults = () => obtainCertificate(config, provider, base);
    return world;
}

const failsWith = expected => actual => {
    assert.equal(actual, expected);
    return true;
};

test('apex and wildcard values are set together, once per name', async t => {
    const world = setup(t, { domains: [ZONE, `*.${ZONE}`, `www.${ZONE}`] });

    const files = await world.run();

    assert.deepEqual(world.sets, [
        { name: APEX, values: [valueFor(ZONE), valueFor(`*.${ZONE}`)] },
        { name: WWW, values: [valueFor(`www.${ZONE}`)] },
    ]);
    assert.deepEqual(world.completed, [ZONE, `*.${ZONE}`, `www.${ZONE}`]);
    assert.deepEqual(world.removes, [APEX, WWW]);
    assert.deepEqual(files, { key: 'KEY', cert: LEAF, fullchain: LEAF + CA, cabundle: CA });
});

test('waits until every value of every name is visible at every resolver', async t => {
    const apex = valueFor(ZONE);
    const wildcard = valueFor(`*.${ZONE}`);
    const www = valueFor(`www.${ZONE}`);
    const world = setup(t, {
        domains: [ZONE, `*.${ZONE}`, `www.${ZONE}`],
        answer(name, ns, { sleeps }) {
            const round = sleeps.length;
            if (name === WWW) return ns === '8.8.8.8' || round >= 4 ? [www] : [];
            if (ns === '8.8.8.8') return round >= 1 ? [wildcard, apex] : [apex];
            if (round >= 3) return [apex, wildcard];
            return round === 2 ? [wildcard] : ['stale'];
        },
    });

    await world.run();

    assert.deepEqual(world.sleeps, [10000, 10000, 10000, 10000, 60000]);
});

test('the default nslookup check reads all TXT values of an answer', async t => {
    const world = setup(t, { domains: [ZONE, `*.${ZONE}`] });

    await world.runWithDefaults();

    assert.deepEqual(world.lookups, [`${APEX}.${ZONE} 8.8.8.8`, `${APEX}.${ZONE} 1.1.1.1`]);
    assert.deepEqual(world.sleeps, [60000]);
});

for (const name of ['completeChallenge', 'waitForValidStatus', 'createCsr', 'finalizeOrder', 'getCertificate']) {
    test(`records are removed when ${name} fails`, async t => {
        const error = new Error(`${name} failed`);
        const world = setup(t, { domains: [ZONE, `www.${ZONE}`], fail: { [name]: error } });

        await assert.rejects(world.run(), failsWith(error));

        assert.deepEqual(world.removes, [APEX, WWW]);
        assert.equal(world.records.size, 0);
    });
}

test('records are removed when propagation times out', async t => {
    const world = setup(t, { domains: [ZONE, `www.${ZONE}`], answer: () => [] });

    await assert.rejects(world.run(), /DNS propagation timeout/);

    assert.deepEqual(world.removes, [APEX, WWW]);
});

test('a name whose writing failed is removed too', async t => {
    const error = new Error('write failed halfway');
    const world = setup(t, { domains: [ZONE, `www.${ZONE}`], fail: { [`set ${WWW}`]: error } });

    await assert.rejects(world.run(), failsWith(error));

    assert.deepEqual(world.removes, [APEX, WWW]);
    assert.equal(world.records.size, 0);
});

test('a name that was never written is not removed', async t => {
    const error = new Error('first write failed');
    const world = setup(t, { domains: [ZONE, `www.${ZONE}`], fail: { [`set ${APEX}`]: error } });

    await assert.rejects(world.run(), failsWith(error));

    assert.deepEqual(world.removes, [APEX]);
});

test('nothing is removed when the run fails before the first write', async t => {
    const error = new Error('no authorizations');
    const world = setup(t, { domains: [ZONE], fail: { getAuthorizations: error } });

    await assert.rejects(world.run(), failsWith(error));

    assert.deepEqual(world.removes, []);
});

test('a failed cleanup is logged and the certificate is still returned', async t => {
    const world = setup(t, {
        domains: [ZONE, `www.${ZONE}`],
        fail: { [`remove ${APEX}`]: new Error('cleanup refused') },
    });

    const files = await world.run();

    assert.equal(files.fullchain, LEAF + CA);
    assert.deepEqual(world.removes, [APEX, WWW]);
    const lines = world.logs.filter(line => line.includes('cleanup refused'));
    assert.equal(lines.length, 1);
    assert.ok(lines[0].includes(APEX));
});

test('a failed cleanup does not hide the real error', async t => {
    const error = new Error('validation failed');
    const world = setup(t, {
        domains: [ZONE, `www.${ZONE}`],
        fail: { waitForValidStatus: error, [`remove ${WWW}`]: new Error('cleanup refused') },
    });

    await assert.rejects(world.run(), failsWith(error));

    assert.deepEqual(world.removes, [APEX, WWW]);
    assert.ok(world.logs.some(line => line.includes(WWW) && line.includes('cleanup refused')));
});
