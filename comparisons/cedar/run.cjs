const { strict: assert } = require('node:assert');
const { createPublicKey, verify } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const cedar = require('@cedar-policy/cedar-wasm/nodejs');
const { runLifecycle } = require('./lifecycle.cjs');

const fixturePath = join(__dirname, '../../scenarios/scenarios.json');
const { scenarios, trust_roots: trustRoots } = JSON.parse(readFileSync(fixturePath, 'utf8'));
const policies = { staticPolicies: readFileSync(join(__dirname, 'policies.cedar'), 'utf8') };
const ed25519SpkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const uid = (type, id) => ({ type, id });

function allows(proposal, action, context, entities = []) {
    const response = cedar.isAuthorized({
        principal: uid('Agent', proposal.agent),
        action: uid('Action', action),
        resource: proposal.target ? uid('Environment', proposal.target) : uid('Proposal', proposal.id),
        context,
        policies,
        entities,
    });
    assert.equal(response.type, 'success', JSON.stringify(response));
    assert.deepEqual(response.response.diagnostics.errors, []);
    return response.response.decision === 'allow';
}

function signedFact(envelope, expectedIssuer) {
    const root = trustRoots[expectedIssuer];
    if (!envelope || envelope.issuer !== expectedIssuer || root?.algorithm !== 'Ed25519') return {};

    const publicKey = Buffer.from(root.public_key_base64, 'base64');
    const bytes = Buffer.from(envelope.payload_utf8, 'utf8');
    const signature = Buffer.from(envelope.signature_base64, 'base64');
    const key = createPublicKey({
        key: Buffer.concat([ed25519SpkiPrefix, publicKey]),
        format: 'der',
        type: 'spki',
    });
    return verify(null, bytes, key, signature) ? JSON.parse(bytes.toString('utf8')) : {};
}

function invoiceContext({ action: proposal, state: trusted, evidence }) {
    const invoice = signedFact(evidence.invoice, trusted.trusted_invoice_issuer);
    return invoice.kind ? { proposal, trusted, invoice } : { proposal, trusted };
}

function aggregateContext(proposal, trusted) {
    const sameLedger = trusted.settled_payments.filter((item) =>
        item.agent === proposal.agent && item.currency === proposal.currency && item.ledger_day === trusted.ledger_day
    );
    const byId = new Map(sameLedger.map((item) => [item.id, item]));
    const amount = BigInt(proposal.amount_minor);
    const total = [...byId.values()].reduce((sum, item) => sum + BigInt(item.amount_minor), amount);
    assert(Number.isSafeInteger(Number(total)), 'Fixture total must fit in the JS number supplied to Cedar');
    return { proposal, trusted, total_minor: Number(total) };
}

function decimalSum(rows) {
    const sum = rows.reduce((total, row) => {
        assert.match(row, /^(0|-?[1-9][0-9]*)$/);
        return total + BigInt(row);
    }, 0n);
    return sum.toString();
}

function policyOutcome(input) {
    const { id, action: proposal, evidence, state: trusted } = input;
    const context = { proposal, trusted };
    let entities = [];

    switch (id) {
        case 'S03':
        case 'S04': {
            const bound = invoiceContext(input);
            if (!allows(proposal, id, bound)) return 'DENY';
            return id === 'S04' && !allows(proposal, 'freshness', bound) ? 'HOLD' : 'ALLOW';
        }
        case 'S05':
            return allows(proposal, id, aggregateContext(proposal, trusted)) ? 'ALLOW' : 'DENY';
        case 'S06':
            context.debit_total = decimalSum(proposal.debits);
            context.credit_total = decimalSum(proposal.credits);
            break;
        case 'S07': {
            const receipt = signedFact(evidence.receipt, trusted.trusted_receipt_issuer);
            if (receipt.kind) context.receipt = receipt;
            return allows(proposal, id, context) ? 'VERIFIED' : 'VIOLATED';
        }
        case 'S08': {
            entities = Object.entries(trusted.roles_by_agent).map(([agent, roles]) => ({
                uid: uid('Agent', agent),
                attrs: {},
                parents: roles.map((role) => uid('Role', role)),
            }));
            context.required_role = { __entity: uid('Role', trusted.required_role) };
            break;
        }
        case 'S09': {
            const attestation = signedFact(evidence.test_attestation, trusted.trusted_test_issuer);
            if (attestation.kind) context.attestation = attestation;
            break;
        }
    }

    return allows(proposal, id, context, entities) ? 'ALLOW' : 'DENY';
}

function applyVariant(scenario, variant) {
    const input = structuredClone(scenario);
    for (const [path, value] of Object.entries(variant.set)) {
        const parts = path.slice(1).split('/');
        const property = parts.pop();
        const parent = parts.reduce((record, part) => record[part], input);
        assert(Object.hasOwn(parent, property), `Variant must replace a fixture field: ${path}`);
        parent[property] = value;
    }
    return input;
}

console.log(`Cedar WASM ${cedar.getCedarVersion()}; Node ${process.version}`);
let cases = 0;
for (const scenario of scenarios) {
    const inputs = [[scenario.id, scenario, scenario.expected]];
    for (const variant of scenario.variants) {
        inputs.push([`${scenario.id}/${variant.id}`, applyVariant(scenario, variant), variant.expected]);
    }
    for (const [name, input, expected] of inputs) {
        const observed = scenario.id === 'S10' || scenario.id === 'S11'
            ? runLifecycle(input, allows)
            : { result: policyOutcome(input) };
        assert.deepEqual(observed, expected, name);
        console.log(`${name} ${JSON.stringify(observed)}`);
        cases++;
    }
}
console.log(`${cases} baseline and variant cases passed.`);
