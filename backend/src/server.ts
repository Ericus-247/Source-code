import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import { config } from './config.js';
import { db } from './database/db.js';
import authRoutes from './routes/authRoutes.js';
import scanRoutes from './routes/scanRoutes.js';
import dashboardRoutes from './routes/dashboardRoutes.js';
import adminRoutes from './routes/adminRoutes.js';

export async function createApp() {
  await db.init();

  const app = express();
  app.use(helmet());
  app.use(
    cors({
      origin: config.frontendOrigin,
      credentials: true,
    })
  );
  app.use(cookieParser());
  app.use(express.json({ limit: '2mb' }));

  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many authentication attempts. Please try again later.' },
  });

  app.get('/api/v1/ping', (_req, res) => {
    res.json({ status: 'ok', service: 'securecode-ai-backend' });
  });

  app.use('/api/v1/auth', authLimiter, authRoutes);
  app.use('/api/v1/scans', scanRoutes);
  app.use('/api/v1', dashboardRoutes);
  app.use('/api/v1/admin', adminRoutes);

  // Global error handler (including multer upload limits)
  app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    if (err?.code === 'LIMIT_FILE_SIZE' || err?.code === 'LIMIT_UNEXPECTED_FILE') {
      res.status(413).json({ error: 'Upload exceeds configured size or file count limit.' });
      return;
    }
    res.status(err?.status || 500).json({
      error: err?.message || 'Internal server error.',
    });
  });

  return app;
}

if (process.argv[1] && process.argv[1].endsWith('server.ts') || process.argv[1]?.endsWith('server.js')) {
  createApp()
    .then((app) => {
      app.listen(config.port, () => {
        console.log(`[SecureCode AI Backend] Listening on http://127.0.0.1:${config.port} (DB: ${db.mode})`);
      });
    })
    .catch((err) => {
      console.error('Failed to start SecureCode AI Backend:', err);
      process.exit(1);
    });
}
