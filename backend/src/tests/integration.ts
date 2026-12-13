import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { createApp } from '../server.js';
import { config } from '../config.js';
import { db } from '../database/db.js';

async function runTests() {
  console.log('--- SecureCode AI End-to-End Integration Suite ---');

  // Use isolated test DB directory so dev DB remains clean
  const testDbDir = path.join(config.backendRoot, 'data', 'test_pgdata');
  fs.rmSync(testDbDir, { recursive: true, force: true });
  config.databaseUrl = `pglite://${testDbDir}`;

  // Configure admin rulesets to include local baseline for fast reliable offline/online testing
  const app = await createApp();
  await db.query(
    `UPDATE scanner_settings SET semgrep_rulesets = '["local/securecode-baseline"]'::jsonb WHERE id = 1`
  );

  const server = app.listen(0);
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 4099;
  const baseUrl = `http://127.0.0.1:${port}/api/v1`;

  try {
    // 1. Verify Protected Route Rejection
    const unauthRes = await fetch(`${baseUrl}/dashboard/stats`);
    assert.equal(unauthRes.status, 401, 'Protected route must reject unauthenticated requests');
    console.log('[PASS] 1. Protected routes require authentication');

    // 2. Verify Registration + Duplicate Detection + Weak Password Rejection
    const weakReg = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Test User',
        email: 'user1@test.local',
        password: '123',
        confirmPassword: '123',
        acceptTerms: true,
      }),
    });
    assert.equal(weakReg.status, 400, 'Weak password must be rejected');

    const reg1 = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Alice Security',
        email: 'alice@test.local',
        password: 'StrongPassword!2026',
        confirmPassword: 'StrongPassword!2026',
        acceptTerms: true,
      }),
    });
    assert.equal(reg1.status, 201, 'Registration should succeed');
    const reg1Data = (await reg1.json()) as { token: string; user: { id: string; role: string } };
    assert.equal(reg1Data.user.role, 'user');

    const dupReg = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Alice Duplicate',
        email: 'alice@test.local',
        password: 'StrongPassword!2026',
        confirmPassword: 'StrongPassword!2026',
        acceptTerms: true,
      }),
    });
    assert.equal(dupReg.status, 409, 'Duplicate email registration must be rejected');
    console.log('[PASS] 2. Registration, password policy & duplicate detection work');

    // 3. Verify Login + Logout + Invalid Login
    const badLogin = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@test.local', password: 'WrongPassword!1' }),
    });
    assert.equal(badLogin.status, 401);

    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@test.local', password: 'StrongPassword!2026', rememberMe: true }),
    });
    assert.equal(loginRes.status, 200);
    const { token: aliceToken } = (await loginRes.json()) as { token: string };
    assert.ok(aliceToken);
    console.log('[PASS] 3. Login & credential validation work');

    // 4. Verify Ordinary User Cannot Access Admin Endpoints
    const nonAdminRes = await fetch(`${baseUrl}/admin/overview`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(nonAdminRes.status, 403, 'Ordinary user must be blocked from admin endpoints');
    console.log('[PASS] 4. Role separation blocks ordinary users from admin functions');

    // 5. Verify Scanner Deep Health (Real Semgrep + Gitleaks)
    const healthRes = await fetch(`${baseUrl}/health?deep=true`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as any;
    assert.equal(health.semgrep.online, true, `Semgrep must be online: ${JSON.stringify(health.semgrep)}`);
    assert.equal(health.semgrep.test_scan_passed, true, 'Semgrep live self-test must pass');
    assert.equal(health.gitleaks.online, true, `Gitleaks must be online: ${JSON.stringify(health.gitleaks)}`);
    assert.equal(health.gitleaks.test_scan_passed, true, 'Gitleaks live self-test must pass');
    assert.equal(health.database.connected, true);
    console.log(
      `[PASS] 5. Live Scanner Health verified (Semgrep ${health.semgrep.version}, Gitleaks ${health.gitleaks.version})`
    );

    // 6. Verify Malicious ZIP Path Traversal & Binary Upload Protections
    const evilZip = new AdmZip();
    evilZip.addFile('evil.py', Buffer.from('print("hi")', 'utf-8'));
    evilZip.getEntries()[0].entryName = '../../evil.py';
    const traversalForm = new FormData();
    traversalForm.append('files', new Blob([new Uint8Array(evilZip.toBuffer())], { type: 'application/zip' }), 'evil.zip');
    const traversalRes = await fetch(`${baseUrl}/scans`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}` },
      body: traversalForm,
    });
    assert.equal(traversalRes.status, 400, 'Malicious ZIP path traversal upload must be rejected');

    const binaryForm = new FormData();
    binaryForm.append('files', new Blob([new Uint8Array([0x4d, 0x5a, 0x00, 0x01])], { type: 'application/octet-stream' }), 'malware.exe');
    const binaryRes = await fetch(`${baseUrl}/scans`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}` },
      body: binaryForm,
    });
    assert.equal(binaryRes.status, 400, 'Binary executable upload must be rejected');
    console.log('[PASS] 6. Path traversal and binary file rejection work');

    // 7. Upload Multi-Language ZIP Project & Run Both Semgrep + Gitleaks Together
    const samplesDir = path.join(config.repoRoot, 'tests', 'synthetic-samples');
    const zip = new AdmZip();
    for (const fileName of ['vulnerable_app.py', 'vulnerable_web.js', 'Dockerfile', 'k8s-deployment.yaml']) {
      zip.addFile(fileName, fs.readFileSync(path.join(samplesDir, fileName)));
    }
    const zipForm = new FormData();
    zipForm.append('files', new Blob([new Uint8Array(zip.toBuffer())], { type: 'application/zip' }), 'synthetic-suite.zip');
    zipForm.append('engines', JSON.stringify(['semgrep', 'gitleaks']));
    zipForm.append('projectName', 'Synthetic Security Benchmark');

    const scanRes = await fetch(`${baseUrl}/scans`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}` },
      body: zipForm,
    });
    assert.equal(scanRes.status, 201, `Scan failed: ${await scanRes.clone().text()}`);
    const scanPayload = (await scanRes.json()) as any;
    assert.equal(scanPayload.status, 'completed');
    assert.ok(scanPayload.languagesDetected.includes('Python'));
    assert.ok(scanPayload.languagesDetected.includes('JavaScript'));
    assert.ok(scanPayload.languagesDetected.includes('Dockerfile'));
    assert.ok(scanPayload.languagesDetected.includes('Kubernetes'));
    assert.ok(scanPayload.summary.totalFindings >= 6, `Expected >= 6 findings, got ${scanPayload.summary.totalFindings}`);
    assert.ok(scanPayload.summary.exposedSecrets >= 1, 'Expected Gitleaks secret finding');
    console.log(
      `[PASS] 7. Multi-language ZIP scan executed Semgrep + Gitleaks (${scanPayload.summary.totalFindings} findings, ${scanPayload.summary.exposedSecrets} secrets)`
    );

    // 8. Fetch Scan Results, Verify Secret Masking & Remediation Generation
    const detailRes = await fetch(`${baseUrl}/scans/${scanPayload.scanId}`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(detailRes.status, 200);
    const detail = (await detailRes.json()) as any;
    const rawSecret = 'ghp_1234567890abcdef1234567890abcdef1234';
    for (const f of detail.findings) {
      assert.equal(f.masked_snippet.includes(rawSecret), false, 'Raw secret must NEVER appear unmasked in findings');
      assert.ok(f.explanation?.whatItIs, 'Every finding must include explanation');
      assert.ok(f.remediation, 'Every finding must include remediation proposal');
    }
    console.log('[PASS] 8. Secret masking, explanations, and remediation generation verified');

    // 9. Verify Explicit Approval Requirement, Apply Fix, Real Re-scan Validation & Rollback
    const tlsFinding = detail.findings.find(
      (f: any) => f.vulnerability_type === 'Insecure TLS Configuration' && f.remediation?.patchedFullContent
    );
    assert.ok(tlsFinding, 'Expected Insecure TLS finding with reliable auto-fix');

    const unapprovedApply = await fetch(
      `${baseUrl}/scans/${scanPayload.scanId}/findings/${tlsFinding.id}/apply-fix`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ approved: false }),
      }
    );
    assert.equal(unapprovedApply.status, 400, 'Applying fix without explicit approval must be rejected');

    const applyRes = await fetch(
      `${baseUrl}/scans/${scanPayload.scanId}/findings/${tlsFinding.id}/apply-fix`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ approved: true }),
      }
    );
    assert.equal(applyRes.status, 200);
    const applyData = (await applyRes.json()) as any;
    assert.equal(applyData.validation.syntaxCheckStatus, 'passed', 'Python syntax check should pass');
    assert.equal(applyData.validation.rescanExecuted, true, 'Security re-scan must execute');
    assert.equal(applyData.validation.originalFindingRemaining, false, 'Original TLS finding should be resolved');
    assert.equal(applyData.validation.overallStatus, 'security_rescan_passed');

    const rollbackRes = await fetch(
      `${baseUrl}/scans/${scanPayload.scanId}/findings/${tlsFinding.id}/rollback`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${aliceToken}` },
      }
    );
    assert.equal(rollbackRes.status, 200);
    const rollbackData = (await rollbackRes.json()) as any;
    assert.equal(rollbackData.file.has_applied_fix, false);
    assert.equal(rollbackData.file.current_content, rollbackData.file.original_content);
    console.log('[PASS] 9. Apply Fix, syntax check, Semgrep/Gitleaks re-scan, and Rollback verified');

    // 10. Verify PDF and JSON Reports (and ensure raw secret is not in report)
    const jsonRepRes = await fetch(`${baseUrl}/scans/${scanPayload.scanId}/report/json`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(jsonRepRes.status, 200);
    const jsonRepText = await jsonRepRes.text();
    assert.equal(jsonRepText.includes(rawSecret), false, 'JSON report must never leak raw secret');

    const pdfRepRes = await fetch(`${baseUrl}/scans/${scanPayload.scanId}/report/pdf`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(pdfRepRes.status, 200);
    const pdfBuf = Buffer.from(await pdfRepRes.arrayBuffer());
    assert.equal(pdfBuf.subarray(0, 4).toString(), '%PDF', 'PDF report must start with %PDF magic header');
    console.log('[PASS] 10. PDF and JSON report generation verified');

    // 11. Verify Cross-User Isolation (User B cannot access User A's scan)
    const reg2 = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Bob Researcher',
        email: 'bob@test.local',
        password: 'StrongPassword!2026',
        confirmPassword: 'StrongPassword!2026',
        acceptTerms: true,
      }),
    });
    const { token: bobToken } = (await reg2.json()) as { token: string };

    const crossUserRes = await fetch(`${baseUrl}/scans/${scanPayload.scanId}`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(crossUserRes.status, 404, 'Users must not access other users scans');
    console.log('[PASS] 11. Cross-user scan isolation verified');

    // 12. Verify Admin Login & Admin Overview
    const adminLoginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: config.adminBootstrapEmail,
        password: config.adminBootstrapPassword,
      }),
    });
    assert.equal(adminLoginRes.status, 200);
    const { token: adminToken } = (await adminLoginRes.json()) as { token: string };
    const adminOverviewRes = await fetch(`${baseUrl}/admin/overview`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(adminOverviewRes.status, 200);
    console.log('[PASS] 12. Administrator authentication & overview verified');

    console.log('\nALL INTEGRATION TESTS PASSED SUCCESSFULLY!');
  } finally {
    server.close();
    fs.rmSync(testDbDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('Integration test suite failed:', err);
  process.exit(1);
});
