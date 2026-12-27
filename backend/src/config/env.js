import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load from backend/.env first, then root .env
dotenv.config({ path: path.resolve(__dirname, '../../.env') });
dotenv.config({ path: path.resolve(__dirname, '../../../.env') });

export const env = {
  port: Number(process.env.PORT || 4000),
  nodeEnv: process.env.NODE_ENV || 'development',
  dbType: process.env.DB_TYPE || 'sqlite',
  sqlitePath: process.env.SQLITE_PATH
    ? path.resolve(__dirname, '../..', process.env.SQLITE_PATH)
    : path.resolve(__dirname, '../../data/trustlens.db'),
  virusTotalApiKey: process.env.VIRUSTOTAL_API_KEY?.trim() || '',
  urlScanApiKey: process.env.URLSCAN_API_KEY?.trim() || '',
  enableCloudLlmFallback: process.env.ENABLE_CLOUD_LLM_FALLBACK === 'true',
  geminiApiKey: process.env.GEMINI_API_KEY?.trim() || '',
  openAiApiKey: process.env.OPENAI_API_KEY?.trim() || '',
  openAiModel: process.env.OPENAI_MODEL?.trim() || 'gpt-4o-mini',
  geminiModel: process.env.GEMINI_MODEL?.trim() || 'gemini-2.5-flash',
};

export function getIntegrationStatus() {
  return {
    rdap: {
      name: 'ICANN Lookup / RDAP',
      configured: true,
      mode: 'public-api',
      detail: 'Public RDAP bootstrap & rdap.org (no API key required)',
    },
    dns: {
      name: 'DNS & IP Resolver',
      configured: true,
      mode: 'native-dns',
      detail: 'Node.js native DNS lookup + passive IP metadata lookup',
    },
    tlsHttp: {
      name: 'Passive TLS & HTTP Inspector',
      configured: true,
      mode: 'passive-readonly',
      detail: 'Read-only TLS handshake & HTTP redirect/header/script observation',
    },
    virusTotal: {
      name: 'VirusTotal API v3',
      configured: Boolean(env.virusTotalApiKey),
      mode: env.virusTotalApiKey ? 'api-key-set' : 'unconfigured',
      detail: env.virusTotalApiKey
        ? 'API key configured securely on backend'
        : 'VIRUSTOTAL_API_KEY not set in backend .env',
    },
    urlScan: {
      name: 'URLScan.io API',
      configured: Boolean(env.urlScanApiKey),
      mode: env.urlScanApiKey ? 'api-key-set' : 'unconfigured',
      detail: env.urlScanApiKey
        ? 'API key configured securely on backend'
        : 'URLSCAN_API_KEY not set in backend .env (public search still attempted)',
    },
    aiEngine: {
      name: 'AI Threat Analysis Engine',
      configured: true,
      llmConfigured: env.enableCloudLlmFallback && Boolean(env.geminiApiKey || env.openAiApiKey),
      provider:
        env.enableCloudLlmFallback && env.geminiApiKey
          ? 'Explainable Engine + Gemini Fallback'
          : env.enableCloudLlmFallback && env.openAiApiKey
          ? 'Explainable Engine + OpenAI Fallback'
          : 'TrustLens Explainable Evidence Engine',
      detail: env.enableCloudLlmFallback
        ? 'Deterministic explainable scoring with optional cloud LLM summary fallback enabled'
        : 'Fast standalone deterministic explainable scoring and 21-category classification',
    },
  };
}
