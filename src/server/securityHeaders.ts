import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import helmet from 'helmet';

export interface SecurityHeadersOptions {
  isProduction: boolean;
  /** Set PREVIEW_EMBED=true in AI Studio preview / iframe embedding environments */
  previewEmbed: boolean;
  /** Enable Strict-Transport-Security when serving behind HTTPS */
  hstsEnabled: boolean;
  /** Optional path to built dist/index.html to compute SHA-256 hashes of any executable inline scripts */
  builtIndexHtmlPath?: string;
}

/**
 * Extracts SHA-256 CSP hashes for any executable inline <script> blocks in index.html
 * (ignores application/ld+json which browsers do not execute as JavaScript).
 */
export function extractInlineScriptHashes(html: string): string[] {
  const hashes: string[] = [];
  const regex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(html)) !== null) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    if (!body.trim()) continue;
    if (/\bsrc\s*=/i.test(attrs)) continue;
    if (/type\s*=\s*["']application\/ld\+json["']/i.test(attrs)) continue;
    const digest = crypto.createHash('sha256').update(body, 'utf-8').digest('base64');
    hashes.push(`'sha256-${digest}'`);
  }
  return hashes;
}

export function createSecurityHeadersMiddleware(options: SecurityHeadersOptions) {
  const enforceStrictProd = options.isProduction && !options.previewEmbed;

  let inlineScriptHashes: string[] = [];
  if (enforceStrictProd && options.builtIndexHtmlPath && fs.existsSync(options.builtIndexHtmlPath)) {
    try {
      const html = fs.readFileSync(options.builtIndexHtmlPath, 'utf-8');
      inlineScriptHashes = extractInlineScriptHashes(html);
    } catch {
      inlineScriptHashes = [];
    }
  }

  const helmetMiddleware = helmet({
    frameguard: enforceStrictProd ? { action: 'deny' } : false,
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    hsts: false, // Controlled explicitly below so HSTS is sent only behind HTTPS / HSTS_ENABLED
    contentSecurityPolicy: enforceStrictProd
      ? {
          directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", ...inlineScriptHashes],
            styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
            fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
            imgSrc: ["'self'", 'data:', 'blob:'],
            connectSrc: ["'self'"],
            workerSrc: ["'self'"],
            manifestSrc: ["'self'"],
            objectSrc: ["'none'"],
            baseUri: ["'self'"],
            formAction: ["'self'"],
            frameAncestors: ["'none'"],
            upgradeInsecureRequests: [],
          },
        }
      : false,
  });

  const permissionsPolicyValue =
    'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()';

  return function securityHeaders(req: Request, res: Response, next: NextFunction): void {
    res.setHeader('Permissions-Policy', permissionsPolicyValue);

    const isHttpsRequest =
      req.secure || req.header('x-forwarded-proto')?.split(',')[0]?.trim().toLowerCase() === 'https';

    if (options.isProduction && options.hstsEnabled && isHttpsRequest) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    helmetMiddleware(req, res, next);
  };
}

export function resolveBuiltIndexHtmlPath(distDir: string): string {
  return path.join(distDir, 'index.html');
}
