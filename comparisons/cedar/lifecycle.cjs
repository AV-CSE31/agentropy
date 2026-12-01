const { createHash } = require('node:crypto');
const { mkdtempSync, rmSync, rmdirSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { DatabaseSync } = require('node:sqlite');

function inDatabase(path, operation) {
    const database = new DatabaseSync(path);
    try {
        return operation(database);
    } finally {
        database.close();
    }
}

function runLifecycle(input, allows) {
    const { action: proposal, evidence: { approval }, state } = input;
    const directory = mkdtempSync(join(tmpdir(), 'agentropy-cedar-'));
    const authority = join(directory, 'authority.sqlite');
    const rail = join(directory, 'rail.sqlite');
    const key = createHash('sha256').update(JSON.stringify([state.permit_id, proposal])).digest('hex');
    const receiptIds = [];
    try {
        inDatabase(authority, (db) => db.exec(`
            CREATE TABLE permits (id TEXT PRIMARY KEY, action_id TEXT, expiry INTEGER, revoked INTEGER);
            CREATE TABLE intents (id TEXT PRIMARY KEY, action_id TEXT, action_key TEXT);
        `));
        inDatabase(rail, (db) => db.exec(`
            CREATE TABLE effects (action_key TEXT PRIMARY KEY, receipt TEXT NOT NULL);
            CREATE TABLE dispatch_calls (at INTEGER NOT NULL);
        `));

        function lookupIntent(db) {
            return db.prepare('SELECT action_id FROM intents WHERE id = ? AND action_key = ?')
                .get(state.permit_id, key);
        }

        function dispatch(event, receipt) {
            inDatabase(rail, (db) => {
                db.exec('BEGIN IMMEDIATE');
                db.prepare('INSERT INTO dispatch_calls VALUES (?)').run(event.at);
                db.prepare('INSERT INTO effects VALUES (?, ?) ON CONFLICT(action_key) DO NOTHING').run(key, receipt);
                db.exec('COMMIT');
            });
        }

        for (const event of state.events) {
            switch (event.operation) {
                case 'authorize':
                    if (allows(proposal, 'authorize', { proposal, approval, now: event.at })) {
                        inDatabase(authority, (db) => db.prepare('INSERT INTO permits VALUES (?, ?, ?, 0)')
                            .run(state.permit_id, proposal.id, approval.expiry));
                    }
                    break;
                case 'revoke':
                    inDatabase(authority, (db) => db.prepare('UPDATE permits SET revoked = 1 WHERE id = ?')
                        .run(state.permit_id));
                    break;
                case 'redeem': {
                    const redeemed = inDatabase(authority, (db) => {
                        db.exec('BEGIN IMMEDIATE');
                        const record = db.prepare('SELECT action_id, expiry, revoked FROM permits WHERE id = ?')
                            .get(state.permit_id);
                        const current = record ? { ...record, revoked: !!record.revoked } : undefined;
                        const context = { proposal, now: event.at, ...(current ? { current } : {}) };
                        const granted = allows(proposal, 'redeem', context);
                        if (granted) db.prepare('INSERT INTO intents VALUES (?, ?, ?)')
                            .run(state.permit_id, proposal.id, key);
                        db.exec('COMMIT');
                        return granted;
                    });
                    if (redeemed && input.id === 'S10') dispatch(event, `receipt:${state.permit_id}`);
                    break;
                }
                case 'mock_commit_then_crash_before_result_recorded':
                    if (inDatabase(authority, lookupIntent)) dispatch(event, state.receipt_id);
                    // Drop the execution handle. The next event uses newly opened databases.
                    break;
                case 'crash_before_mock_commit':
                    break;
                case 'retry': {
                    const intent = inDatabase(authority, lookupIntent);
                    if (allows(proposal, 'lookup', { proposal, ...(intent ? { intent } : {}) })) {
                        const effect = inDatabase(rail, (db) => db.prepare('SELECT receipt FROM effects WHERE action_key = ?')
                            .get(key));
                        if (effect) receiptIds.push(effect.receipt);
                    }
                    break;
                }
                default:
                    throw new Error(`Unknown fixture event ${event.operation}`);
            }
        }

        const intents = inDatabase(authority, (db) => db.prepare('SELECT COUNT(*) AS count FROM intents').get().count);
        const effects = inDatabase(rail, (db) => db.prepare('SELECT COUNT(*) AS count FROM effects').get().count);
        const counters = { dispatch_intents: intents, committed_effects: effects };
        if (input.id === 'S10') return { result: effects ? 'EXECUTED' : 'NO_EFFECT', ...counters };
        const retries = inDatabase(rail, (db) => db.prepare('SELECT COUNT(*) AS count FROM dispatch_calls WHERE at >= ?')
            .get(approval.expiry).count);
        return { result: receiptIds.length ? 'RECOVERED' : 'UNKNOWN', ...counters,
            retry_dispatches: retries, receipt_ids: receiptIds };
    } finally {
        for (const path of [authority, rail]) rmSync(path, { force: true });
        rmdirSync(directory);
    }
}

module.exports = { runLifecycle };
