const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Synthetic fake credential for Gitleaks detection testing only
const githubToken = 'ghp_1234567890abcdef1234567890abcdef1234';

function renderProfile(el, bio) {
  // Synthetic DOM XSS test case
  el.innerHTML = bio;
}

function readUserUpload(baseDir, filename) {
  // Synthetic Path Traversal test case
  return fs.readFileSync(path.join(baseDir, filename), 'utf8');
}

function legacyHash(val) {
  return crypto.createHash('sha1').update(val).digest('hex');
}

module.exports = { githubToken, renderProfile, readUserUpload, legacyHash };
