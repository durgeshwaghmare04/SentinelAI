/**
 * Creates the documented local demo admin account.
 * Reads credentials from environment variables so nothing is hardcoded
 * in source. Falls back to a clearly-labelled local-demo default password
 * ONLY for convenience in academic demos — change this before any real use.
 */
require('dotenv').config();
const bcrypt = require('bcryptjs');
const db = require('../db/database');

const email = process.env.SEED_ADMIN_EMAIL || 'admin@sentinel.ai';
const password = process.env.SEED_ADMIN_PASSWORD || 'ChangeMe123!';

const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);

if (existing) {
  console.log(`Seed admin already exists: ${email}`);
} else {
  const hash = bcrypt.hashSync(password, 10);
  db.prepare(
    'INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)'
  ).run(email, hash, 'admin');
  console.log(`Seed admin created: ${email}`);
  if (!process.env.SEED_ADMIN_PASSWORD) {
    console.log(
      `Using default demo password "ChangeMe123!" — set SEED_ADMIN_PASSWORD in .env to override.`
    );
  }
}
