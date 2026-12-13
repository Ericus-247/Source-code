import fs from 'node:fs';
import path from 'node:path';
import { Pool } from 'pg';
import { PGlite } from '@electric-sql/pglite';
import bcrypt from 'bcryptjs';
import { config } from '../config.js';

export interface QueryResult<T = Record<string, any>> {
  rows: T[];
  rowCount: number;
}

class DatabaseClient {
  private pool: Pool | null = null;
  private pglite: PGlite | null = null;
  public mode: 'postgres' | 'pglite' = 'pglite';

  async init(): Promise<void> {
    if (config.databaseUrl.startsWith('postgres://') || config.databaseUrl.startsWith('postgresql://')) {
      this.mode = 'postgres';
      this.pool = new Pool({ connectionString: config.databaseUrl });
      await this.pool.query('SELECT 1');
    } else {
      this.mode = 'pglite';
      const rawPath = config.databaseUrl.replace(/^pglite:\/\//, '') || path.join(config.backendRoot, 'data', 'pgdata');
      const dataDir = path.isAbsolute(rawPath) ? rawPath : path.resolve(config.backendRoot, rawPath);
      fs.mkdirSync(dataDir, { recursive: true });
      this.pglite = new PGlite(dataDir);
      await this.pglite.waitReady;
    }

    const schemaPath = path.join(config.backendRoot, 'src', 'database', 'schema.sql');
    const schemaSql = fs.readFileSync(schemaPath, 'utf-8');
    await this.exec(schemaSql);
    await this.bootstrapAdmin();
  }

  async query<T = Record<string, any>>(sql: string, params: unknown[] = []): Promise<QueryResult<T>> {
    if (this.pool) {
      const res = await this.pool.query(sql, params);
      return { rows: res.rows as T[], rowCount: res.rowCount ?? res.rows.length };
    }
    if (this.pglite) {
      const res = await this.pglite.query<T>(sql, params);
      return { rows: res.rows, rowCount: res.affectedRows ?? res.rows.length };
    }
    throw new Error('Database is not initialized.');
  }

  async exec(sql: string): Promise<void> {
    if (this.pool) {
      await this.pool.query(sql);
      return;
    }
    if (this.pglite) {
      await this.pglite.exec(sql);
      return;
    }
    throw new Error('Database is not initialized.');
  }

  async healthCheck(): Promise<{ connected: boolean; engine: string; error?: string }> {
    try {
      await this.query('SELECT 1 AS ok');
      return { connected: true, engine: this.mode === 'postgres' ? 'PostgreSQL' : 'PostgreSQL (Embedded PGlite)' };
    } catch (err) {
      return {
        connected: false,
        engine: this.mode,
        error: err instanceof Error ? err.message : 'Database connection error',
      };
    }
  }

  private async bootstrapAdmin(): Promise<void> {
    if (!config.adminBootstrapEmail || !config.adminBootstrapPassword) return;
    const existing = await this.query<{ id: string }>(
      `SELECT id FROM profiles WHERE role = 'admin' LIMIT 1`
    );
    if (existing.rows.length > 0) return;

    const hash = await bcrypt.hash(config.adminBootstrapPassword, 12);
    await this.query(
      `INSERT INTO profiles (full_name, email, password_hash, role, email_verified)
       VALUES ($1, $2, $3, 'admin', TRUE)
       ON CONFLICT (email) DO NOTHING`,
      [config.adminBootstrapName, config.adminBootstrapEmail.toLowerCase(), hash]
    );
  }
}

export const db = new DatabaseClient();
