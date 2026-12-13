import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const backendRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(backendRoot, '..');

// Load .env from backend root or repo root if present
dotenv.config({ path: path.join(backendRoot, '.env') });
dotenv.config({ path: path.join(repoRoot, '.env') });

export const config = {
  port: Number(process.env.PORT || 4000),
  nodeEnv: process.env.NODE_ENV || 'development',
  frontendOrigin: process.env.FRONTEND_ORIGIN || 'http://localhost:5173',
  jwtSecret: process.env.JWT_SECRET || 'dev-only-change-in-production-securecode-ai-secret',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '24h',
  jwtRememberExpiresIn: process.env.JWT_REMEMBER_EXPIRES_IN || '7d',
  databaseUrl: process.env.DATABASE_URL || `pglite://${path.join(backendRoot, 'data', 'pgdata')}`,
  scannerServiceUrl: (process.env.SCANNER_SERVICE_URL || 'http://127.0.0.1:8001').replace(/\/+$/, ''),
  scannerServiceApiKey: process.env.SCANNER_SERVICE_API_KEY || 'dev-scanner-internal-key',
  scannerTimeoutMs: Number(process.env.SCANNER_TIMEOUT_MS || 60000),
  maxFileBytes: Number(process.env.MAX_FILE_BYTES || 1048576),
  maxTotalUploadBytes: Number(process.env.MAX_TOTAL_UPLOAD_BYTES || 10485760),
  adminBootstrapEmail: process.env.ADMIN_BOOTSTRAP_EMAIL || 'admin@securecode.local',
  adminBootstrapPassword: process.env.ADMIN_BOOTSTRAP_PASSWORD || 'ChangeMe!Admin2026',
  adminBootstrapName: process.env.ADMIN_BOOTSTRAP_NAME || 'Platform Administrator',
  backendRoot,
  repoRoot,
};
