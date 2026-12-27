import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { env } from './config/env.js';
import { getDb } from './db/database.js';
import { seedIllustrativeData } from './db/seed.js';

import dashboardRoutes from './routes/dashboardRoutes.js';
import investigationRoutes from './routes/investigationRoutes.js';
import complaintRoutes from './routes/complaintRoutes.js';
import intelligenceRoutes from './routes/intelligenceRoutes.js';
import settingsRoutes from './routes/settingsRoutes.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Initialize DB & seed illustrative data if empty
getDb();
seedIllustrativeData();

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '2mb' }));

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', service: 'TrustLens AI Backend', timestamp: new Date().toISOString() });
});

app.use('/api/dashboard', dashboardRoutes);
app.use('/api/investigations', investigationRoutes);
app.use('/api/complaints', complaintRoutes);
app.use('/api/intelligence', intelligenceRoutes);
app.use('/api/settings', settingsRoutes);

// Serve built frontend in production if present
const frontendDist = path.resolve(__dirname, '../../frontend/dist');
if (fs.existsSync(frontendDist)) {
  app.use(express.static(frontendDist));
  app.get('*', (req, res) => {
    if (!req.path.startsWith('/api')) {
      res.sendFile(path.join(frontendDist, 'index.html'));
    }
  });
}

app.listen(env.port, () => {
  console.log(`TrustLens AI API listening on http://localhost:${env.port}`);
});
