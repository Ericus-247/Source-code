import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { db } from '../database/db.js';
import {
  clearAuthCookie,
  hashPassword,
  hashResetToken,
  requireAuth,
  setAuthCookie,
  signSessionToken,
  validatePasswordStrength,
  verifyPassword,
  type AuthenticatedRequest,
} from '../security/auth.js';

const router = Router();

const registerSchema = z.object({
  fullName: z.string().trim().min(2, 'Full name must be at least 2 characters.').max(120),
  email: z.string().trim().email('Please enter a valid email address.').max(255),
  password: z.string().min(8).max(128),
  confirmPassword: z.string().min(8).max(128),
  acceptTerms: z.literal(true, {
    errorMap: () => ({ message: 'You must agree to the Terms of Service and Privacy Policy.' }),
  }),
});

const loginSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address.'),
  password: z.string().min(1, 'Password is required.'),
  rememberMe: z.boolean().optional().default(false),
});

router.post('/register', async (req: Request, res: Response) => {
  try {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid registration data.' });
      return;
    }

    const { fullName, email, password, confirmPassword } = parsed.data;
    if (password !== confirmPassword) {
      res.status(400).json({ error: 'Passwords do not match.' });
      return;
    }

    const pwdError = validatePasswordStrength(password);
    if (pwdError) {
      res.status(400).json({ error: pwdError });
      return;
    }

    const normalizedEmail = email.toLowerCase();
    const existing = await db.query<{ id: string }>(
      `SELECT id FROM profiles WHERE email = $1 LIMIT 1`,
      [normalizedEmail]
    );
    if (existing.rows.length > 0) {
      res.status(409).json({ error: 'An account with this email address already exists.' });
      return;
    }

    const passwordHash = await hashPassword(password);
    const created = await db.query<{
      id: string;
      full_name: string;
      email: string;
      role: 'user' | 'admin';
      created_at: string;
    }>(
      `INSERT INTO profiles (full_name, email, password_hash, role, email_verified)
       VALUES ($1, $2, $3, 'user', TRUE)
       RETURNING id, full_name, email, role, created_at`,
      [fullName, normalizedEmail, passwordHash]
    );

    const profile = created.rows[0];
    const authUser = {
      id: profile.id,
      email: profile.email,
      fullName: profile.full_name,
      role: profile.role,
    };
    const token = signSessionToken(authUser, false);
    setAuthCookie(res, token, false);

    res.status(201).json({
      user: authUser,
      token,
      message: 'Account created successfully.',
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Registration failed.' });
  }
});

router.post('/login', async (req: Request, res: Response) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid login credentials.' });
      return;
    }

    const { email, password, rememberMe } = parsed.data;
    const normalizedEmail = email.toLowerCase();

    const result = await db.query<{
      id: string;
      full_name: string;
      email: string;
      password_hash: string;
      role: 'user' | 'admin';
      is_active: boolean;
    }>(
      `SELECT id, full_name, email, password_hash, role, is_active FROM profiles WHERE email = $1 LIMIT 1`,
      [normalizedEmail]
    );

    if (result.rows.length === 0) {
      res.status(401).json({ error: 'Invalid email address or password.' });
      return;
    }

    const row = result.rows[0];
    if (!row.is_active) {
      res.status(403).json({ error: 'This account has been deactivated. Contact an administrator.' });
      return;
    }

    const valid = await verifyPassword(password, row.password_hash);
    if (!valid) {
      res.status(401).json({ error: 'Invalid email address or password.' });
      return;
    }

    await db.query(`UPDATE profiles SET last_login_at = NOW(), updated_at = NOW() WHERE id = $1`, [row.id]);

    const authUser = {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      role: row.role,
    };
    const token = signSessionToken(authUser, rememberMe);
    setAuthCookie(res, token, rememberMe);

    res.json({
      user: authUser,
      token,
      rememberMe,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Sign-in failed.' });
  }
});

router.post('/logout', (_req: Request, res: Response) => {
  clearAuthCookie(res);
  res.json({ message: 'Logged out successfully.' });
});

router.get('/me', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const userRow = await db.query<{
    id: string;
    full_name: string;
    email: string;
    role: 'user' | 'admin';
    email_verified: boolean;
    last_login_at: string | null;
    created_at: string;
  }>(
    `SELECT id, full_name, email, role, email_verified, last_login_at, created_at FROM profiles WHERE id = $1 LIMIT 1`,
    [req.user!.id]
  );

  if (userRow.rows.length === 0) {
    res.status(404).json({ error: 'Profile not found.' });
    return;
  }

  const row = userRow.rows[0];
  res.json({
    user: {
      id: row.id,
      fullName: row.full_name,
      email: row.email,
      role: row.role,
      emailVerified: row.email_verified,
      lastLoginAt: row.last_login_at,
      createdAt: row.created_at,
    },
  });
});

router.patch('/profile', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const schema = z.object({
    fullName: z.string().trim().min(2).max(120),
    email: z.string().trim().email().max(255),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid profile fields.' });
    return;
  }

  const normalizedEmail = parsed.data.email.toLowerCase();
  const conflict = await db.query<{ id: string }>(
    `SELECT id FROM profiles WHERE email = $1 AND id <> $2 LIMIT 1`,
    [normalizedEmail, req.user!.id]
  );
  if (conflict.rows.length > 0) {
    res.status(409).json({ error: 'Another account already uses that email address.' });
    return;
  }

  const updated = await db.query<{ id: string; full_name: string; email: string; role: 'user' | 'admin' }>(
    `UPDATE profiles SET full_name = $1, email = $2, updated_at = NOW() WHERE id = $3
     RETURNING id, full_name, email, role`,
    [parsed.data.fullName, normalizedEmail, req.user!.id]
  );

  const row = updated.rows[0];
  res.json({
    user: { id: row.id, fullName: row.full_name, email: row.email, role: row.role },
    message: 'Profile updated successfully.',
  });
});

router.post('/change-password', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const schema = z.object({
    currentPassword: z.string().min(1),
    newPassword: z.string().min(8).max(128),
    confirmPassword: z.string().min(8).max(128),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'All password fields are required.' });
    return;
  }

  if (parsed.data.newPassword !== parsed.data.confirmPassword) {
    res.status(400).json({ error: 'New passwords do not match.' });
    return;
  }

  const pwdErr = validatePasswordStrength(parsed.data.newPassword);
  if (pwdErr) {
    res.status(400).json({ error: pwdErr });
    return;
  }

  const rowRes = await db.query<{ password_hash: string }>(
    `SELECT password_hash FROM profiles WHERE id = $1 LIMIT 1`,
    [req.user!.id]
  );
  if (rowRes.rows.length === 0) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }

  const valid = await verifyPassword(parsed.data.currentPassword, rowRes.rows[0].password_hash);
  if (!valid) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }

  const newHash = await hashPassword(parsed.data.newPassword);
  await db.query(`UPDATE profiles SET password_hash = $1, updated_at = NOW() WHERE id = $2`, [
    newHash,
    req.user!.id,
  ]);
  res.json({ message: 'Password updated successfully.' });
});

router.post('/forgot-password', async (req: Request, res: Response) => {
  const schema = z.object({ email: z.string().trim().email() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }

  const normalizedEmail = parsed.data.email.toLowerCase();
  const userRes = await db.query<{ id: string }>(`SELECT id FROM profiles WHERE email = $1 LIMIT 1`, [
    normalizedEmail,
  ]);

  let devResetToken: string | undefined;
  if (userRes.rows.length > 0) {
    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashResetToken(rawToken);
    await db.query(
      `INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
       VALUES ($1, $2, NOW() + INTERVAL '30 minutes')`,
      [userRes.rows[0].id, tokenHash]
    );
    if (process.env.NODE_ENV !== 'production') {
      devResetToken = rawToken;
    }
  }

  res.json({
    message: 'If an account with that email exists, password reset instructions have been issued.',
    ...(devResetToken ? { devResetToken } : {}),
  });
});

router.post('/reset-password', async (req: Request, res: Response) => {
  const schema = z.object({
    token: z.string().min(16),
    newPassword: z.string().min(8).max(128),
    confirmPassword: z.string().min(8).max(128),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Valid reset token and new password are required.' });
    return;
  }
  if (parsed.data.newPassword !== parsed.data.confirmPassword) {
    res.status(400).json({ error: 'Passwords do not match.' });
    return;
  }

  const pwdErr = validatePasswordStrength(parsed.data.newPassword);
  if (pwdErr) {
    res.status(400).json({ error: pwdErr });
    return;
  }

  const tokenHash = hashResetToken(parsed.data.token);
  const tokenRes = await db.query<{ id: string; user_id: string }>(
    `SELECT id, user_id FROM password_reset_tokens
     WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW()
     LIMIT 1`,
    [tokenHash]
  );

  if (tokenRes.rows.length === 0) {
    res.status(400).json({ error: 'Reset token is invalid or has expired.' });
    return;
  }

  const newHash = await hashPassword(parsed.data.newPassword);
  await db.query(`UPDATE profiles SET password_hash = $1, updated_at = NOW() WHERE id = $2`, [
    newHash,
    tokenRes.rows[0].user_id,
  ]);
  await db.query(`UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1`, [tokenRes.rows[0].id]);

  res.json({ message: 'Password has been reset successfully. You can now sign in.' });
});

export default router;
