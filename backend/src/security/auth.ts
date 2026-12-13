import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import type { NextFunction, Request, Response } from 'express';
import { config } from '../config.js';
import { db } from '../database/db.js';

export interface AuthUser {
  id: string;
  email: string;
  fullName: string;
  role: 'user' | 'admin';
}

export interface AuthenticatedRequest extends Request {
  user?: AuthUser;
}

const PASSWORD_POLICY_RE = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z\d]).{8,128}$/;

export function validatePasswordStrength(password: string): string | null {
  if (!PASSWORD_POLICY_RE.test(password)) {
    return 'Password must be 8-128 characters and include uppercase, lowercase, a number, and a special character.';
  }
  return null;
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 12);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

export function signSessionToken(user: AuthUser, rememberMe = false): string {
  const expiresIn = rememberMe ? config.jwtRememberExpiresIn : config.jwtExpiresIn;
  return jwt.sign(
    {
      sub: user.id,
      email: user.email,
      fullName: user.fullName,
      role: user.role,
    },
    config.jwtSecret,
    { expiresIn: expiresIn as jwt.SignOptions['expiresIn'] }
  );
}

export function hashResetToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function setAuthCookie(res: Response, token: string, rememberMe: boolean): void {
  const maxAge = rememberMe ? 7 * 24 * 60 * 60 * 1000 : 24 * 60 * 60 * 1000;
  res.cookie('sc_token', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.nodeEnv === 'production',
    maxAge,
    path: '/',
  });
}

export function clearAuthCookie(res: Response): void {
  res.clearCookie('sc_token', { path: '/' });
}

export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const authHeader = req.headers.authorization;
    const bearer = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    const token = bearer || req.cookies?.sc_token;

    if (!token) {
      res.status(401).json({ error: 'Authentication required. Please sign in.' });
      return;
    }

    const decoded = jwt.verify(token, config.jwtSecret) as {
      sub: string;
      email: string;
      fullName: string;
      role: 'user' | 'admin';
    };

    const userRes = await db.query<{
      id: string;
      email: string;
      full_name: string;
      role: 'user' | 'admin';
      is_active: boolean;
    }>(`SELECT id, email, full_name, role, is_active FROM profiles WHERE id = $1 LIMIT 1`, [decoded.sub]);

    if (userRes.rows.length === 0) {
      res.status(401).json({ error: 'Session is no longer valid.' });
      return;
    }
    const row = userRes.rows[0];
    if (!row.is_active) {
      res.status(403).json({ error: 'Account has been deactivated by an administrator.' });
      return;
    }

    req.user = {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      role: row.role,
    };
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired session. Please sign in again.' });
  }
}

export function requireAdmin(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (req.user.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges are required for this operation.' });
    return;
  }
  next();
}
