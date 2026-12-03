/**
 * Runs every .sql file in this directory, in filename order, against the
 * configured SQLite database. Safe to re-run — all statements use
 * CREATE TABLE IF NOT EXISTS.
 */
const fs = require('fs');
const path = require('path');
const db = require('../db/database');

const dir = __dirname;
const files = fs.readdirSync(dir).filter((f) => f.endsWith('.sql')).sort();

for (const file of files) {
  const sql = fs.readFileSync(path.join(dir, file), 'utf8');
  console.log(`Applying migration: ${file}`);
  db.exec(sql);
}

// Seed the initial DTCL thresholds for every attack category we support.
const categories = [
  'DoS', 'DDoS', 'Port Scan', 'Brute Force', 'Botnet',
  'Web Attack', 'Infiltration', 'UNKNOWN ANOMALY',
];
const insert = db.prepare(`
  INSERT OR IGNORE INTO dtcl_state (attack_category, initial_threshold, current_threshold)
  VALUES (?, ?, ?)
`);
const tx = db.transaction(() => {
  for (const c of categories) insert.run(c, 0.70, 0.70);
});
tx();

console.log('Migrations complete.');
