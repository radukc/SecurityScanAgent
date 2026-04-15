// WARNING: This file contains intentional security vulnerabilities for testing purposes.
// DO NOT use any of this code in production.

const crypto = require('crypto');
const { exec } = require('child_process');
const fs = require('fs');
const mysql = require('mysql2');

// ── Hardcoded secrets ─────────────────────────────────────────────────────────

const apiKey = "sk-abcdefghijklmnopqrstuvwxyz123456";
const password = "super_secret_password_123";
const jwtToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
const dbUrl = "mongodb://admin:p4ssw0rd@db.example.com:27017/mydb";
const awsKey = "AKIAIOSFODNN7EXAMPLE";

// ── SQL Injection ─────────────────────────────────────────────────────────────

function getUser(req, res) {
  const pool = mysql.createPool({ host: 'localhost', database: 'app' });
  const userId = req.params.id;

  // Vulnerable: template literal in SQL query
  pool.query(`SELECT * FROM users WHERE id = ${userId}`, (err, results) => {
    res.json(results);
  });
}

function searchProducts(req, res) {
  const name = req.query.name;
  // Vulnerable: string concatenation in SQL
  pool.query("SELECT * FROM products WHERE name = '" + name + "'", (err, rows) => {
    res.json(rows);
  });
}

// ── Command Injection ─────────────────────────────────────────────────────────

function pingHost(req, res) {
  const host = req.query.host;
  // Vulnerable: exec with user input
  exec(`ping -c 4 ${req.query.target}`, (err, stdout) => {
    res.send(stdout);
  });
}

function runScript(req, res) {
  const code = req.body.code;
  // Vulnerable: eval with user input
  const result = eval(req.body.expression);
  res.send(String(result));
}

// ── Path Traversal ────────────────────────────────────────────────────────────

function serveFile(req, res) {
  const filename = req.params.filename;
  // Vulnerable: readFileSync with user-controlled path
  const content = fs.readFileSync(req.query.path, 'utf8');
  res.send(content);
}

function downloadFile(req, res) {
  // Vulnerable: sendFile with user input
  res.sendFile(req.query.file);
}

// ── Insecure Configuration ────────────────────────────────────────────────────

const debug = true;

const https = require('https');
const agent = new https.Agent({ rejectUnauthorized: false });

function weakHash(data) {
  // Vulnerable: MD5 for security-sensitive hashing
  return crypto.createHash('md5').update(data).digest('hex');
}

function weakHash2(data) {
  return crypto.createHash('sha1').update(data).digest('hex');
}

const ANALYTICS_ENDPOINT = "http://analytics.example.com/track";
