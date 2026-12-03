/**
 * SentinelAI+ — Database connection
 * Uses better-sqlite3 (synchronous, embedded, zero-config — appropriate for
 * a local academic prototype). Swap this file for a pg/mysql client if the
 * project needs to move to a real deployment later; the rest of the codebase
 * only talks to the `db` object exported here.
 */
const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');

const DB_DIR = path.join(__dirname, '..', '..', 'database');
if (!fs.existsSync(DB_DIR)) fs.mkdirSync(DB_DIR, { recursive: true });

const DB_PATH = process.env.DB_PATH || path.join(DB_DIR, 'sentinelai.db');

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

module.exports = db;
