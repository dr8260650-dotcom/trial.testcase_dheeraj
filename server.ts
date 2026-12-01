import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';
import {
  CampusStore,
  hashPassword,
  sanitizeUser,
  verifyPassword,
  type StoredMatchRecord,
  type StoredUser,
} from './server/store';
import {
  isValidSafeImageUrl,
  maskReporterIdentity,
  validateClaimForm,
  validateItemReportForm,
  validateRegistrationForm,
} from './src/utils/campusLogic';
import type {
  Claim,
  ItemReport,
  ItemStatus,
  NotificationItem,
  User,
  UserRole,
} from './src/types/campus';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
    ? process.env.SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;
const UPLOADS_ROOT = path.resolve(process.cwd(), 'uploads');
const UPLOAD_ITEMS_DIR = path.resolve(UPLOADS_ROOT, 'items');
const UPLOAD_CLAIMS_DIR = path.resolve(UPLOADS_ROOT, 'claims');

fs.mkdirSync(UPLOAD_ITEMS_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_CLAIMS_DIR, { recursive: true });

const store = new CampusStore();

// ---------------------------------------------------------------------------
// JWT Token Helpers (Access + Refresh with JTI Blacklist Support)
// ---------------------------------------------------------------------------

interface TokenPayload {
  sub: string;
  role: UserRole;
  token_type: 'access' | 'refresh';
  jti: string;
  exp: number;
}

function signJwtToken(
  user: User,
  tokenType: 'access' | 'refresh',
  ttlMs: number,
): string {
  const payload: TokenPayload = {
    sub: user.id,
    role: user.role,
    token_type: tokenType,
    jti: crypto.randomUUID(),
    exp: Date.now() + ttlMs,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf-8').toString('base64url');
  const signature = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${signature}`;
}

function issueTokenPair(user: User): { access: string; refresh: string } {
  return {
    access: signJwtToken(user, 'access', 1000 * 60 * 60), // 1 hour
    refresh: signJwtToken(user, 'refresh', 1000 * 60 * 60 * 24 * 7), // 7 days
  };
}

function verifyJwtToken(
  token: string,
  expectedType: 'access' | 'refresh',
): TokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;
  try {
    const parsed = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf-8'),
    ) as TokenPayload;
    if (
      !parsed.sub ||
      !parsed.exp ||
      !parsed.jti ||
      parsed.token_type !== expectedType ||
      parsed.exp < Date.now()
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

interface AuthedRequest extends Request {
  currentUser?: StoredUser;
}

function extractUser(req: Request): StoredUser | undefined {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return undefined;
  const token = auth.slice(7).trim();
  const payload = verifyJwtToken(token, 'access');
  if (!payload) return undefined;
  const user = store.getState().users.find((u) => u.id === payload.sub);
  if (!user || user.status !== 'active') return undefined;
  return user;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const user = extractUser(req);
  if (!user) {
    res.status(401).json({ detail: 'Authentication required. Please sign in.' });
    return;
  }
  req.currentUser = user;
  next();
}

function requireRole(roles: UserRole[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    const user = extractUser(req);
    if (!user) {
      res.status(401).json({ detail: 'Authentication required.' });
      return;
    }
    if (!roles.includes(user.role)) {
      res.status(403).json({ detail: 'Insufficient permissions for this action.' });
      return;
    }
    req.currentUser = user;
    next();
  };
}

function verifyEnvAdminPasscode(passcode: string): boolean {
  const expected = process.env.CAMPUSFIND_ADMIN_PASSCODE?.trim();
  if (!expected) return false;
  const a = Buffer.from(passcode);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// ---------------------------------------------------------------------------
// Safe Multipart/Form-Data Parser & Magic-Byte Image Validation
// ---------------------------------------------------------------------------

interface UploadedImageFile {
  fieldName: string;
  mimeType: 'image/png' | 'image/jpeg' | 'image/webp';
  extension: 'png' | 'jpg' | 'webp';
  buffer: Buffer;
}

interface ParsedMultipartBody {
  fields: Record<string, string>;
  files: Record<string, UploadedImageFile>;
}

function detectImageType(buffer: Buffer): { mime: 'image/png' | 'image/jpeg' | 'image/webp'; ext: 'png' | 'jpg' | 'webp' } | null {
  if (buffer.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return { mime: 'image/png', ext: 'png' };
  }
  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { mime: 'image/jpeg', ext: 'jpg' };
  }
  // WEBP: RIFF....WEBP
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { mime: 'image/webp', ext: 'webp' };
  }
  return null;
}

function readMultipartRequest(req: Request): Promise<ParsedMultipartBody> {
  return new Promise((resolve, reject) => {
    const contentType = req.headers['content-type'] || '';
    const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
    if (!boundaryMatch) {
      reject(new Error('Missing multipart boundary header.'));
      return;
    }
    const boundary = boundaryMatch[1] || boundaryMatch[2];
    const boundaryBuf = Buffer.from(`--${boundary}`, 'latin1');

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const maxTotal = MAX_UPLOAD_BYTES + 512 * 1024;

    req.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > maxTotal) {
        req.destroy();
        reject(new Error('Upload payload exceeds maximum 5 MB limit.'));
        return;
      }
      chunks.push(chunk);
    });

    req.on('error', (err) => reject(err));

    req.on('end', () => {
      try {
        const body = Buffer.concat(chunks);
        const fields: Record<string, string> = {};
        const files: Record<string, UploadedImageFile> = {};

        let cursor = body.indexOf(boundaryBuf);
        while (cursor !== -1) {
          const partStart = cursor + boundaryBuf.length;
          // End marker `--`
          if (body.subarray(partStart, partStart + 2).toString('latin1') === '--') {
            break;
          }
          const nextBoundary = body.indexOf(boundaryBuf, partStart);
          if (nextBoundary === -1) break;

          // Skip leading CRLF after boundary
          const contentStart =
            body[partStart] === 0x0d && body[partStart + 1] === 0x0a
              ? partStart + 2
              : partStart;
          // Trim trailing CRLF before next boundary
          const contentEnd =
            body[nextBoundary - 2] === 0x0d && body[nextBoundary - 1] === 0x0a
              ? nextBoundary - 2
              : nextBoundary;

          const part = body.subarray(contentStart, contentEnd);
          const headerSep = part.indexOf(Buffer.from('\r\n\r\n', 'latin1'));
          if (headerSep !== -1) {
            const rawHeaders = part.subarray(0, headerSep).toString('utf-8');
            const partBody = part.subarray(headerSep + 4);
            const nameMatch = rawHeaders.match(/name="([^"]+)"/i);
            const filenameMatch = rawHeaders.match(/filename="([^"]*)"/i);

            if (nameMatch) {
              const fieldName = nameMatch[1];
              if (filenameMatch && filenameMatch[1]) {
                if (partBody.length > MAX_UPLOAD_BYTES) {
                  reject(new Error('Image file must be smaller than 5 MB.'));
                  return;
                }
                const detected = detectImageType(partBody);
                if (!detected) {
                  reject(new Error('Only valid PNG, JPEG, or WebP images are supported.'));
                  return;
                }
                files[fieldName] = {
                  fieldName,
                  mimeType: detected.mime,
                  extension: detected.ext,
                  buffer: partBody,
                };
              } else {
                fields[fieldName] = partBody.toString('utf-8');
              }
            }
          }
          cursor = nextBoundary;
        }

        resolve({ fields, files });
      } catch (err) {
        reject(err);
      }
    });
  });
}

function saveUploadedImage(file: UploadedImageFile, scope: 'items' | 'claims'): string {
  const baseDir = scope === 'items' ? UPLOAD_ITEMS_DIR : UPLOAD_CLAIMS_DIR;
  const filename = `${crypto.randomUUID()}.${file.extension}`;
  const targetPath = path.resolve(baseDir, filename);
  if (!targetPath.startsWith(baseDir + path.sep)) {
    throw new Error('Invalid upload target path.');
  }
  fs.writeFileSync(targetPath, file.buffer);
  return scope === 'items' ? `/media/items/${filename}` : `/api/media/claims/${filename}`;
}

async function parseBodyOrMultipart(
  req: Request,
): Promise<{ body: Record<string, unknown>; files: Record<string, UploadedImageFile> }> {
  const ct = req.headers['content-type'] || '';
  if (ct.toLowerCase().includes('multipart/form-data')) {
    const parsed = await readMultipartRequest(req);
    return { body: parsed.fields, files: parsed.files };
  }
  return {
    body: (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>,
    files: {},
  };
}

// ---------------------------------------------------------------------------
// DRF-Compatible Serializers
// ---------------------------------------------------------------------------

function serializeUser(user: StoredUser) {
  const safe = sanitizeUser(user);
  return {
    id: safe.id,
    name: safe.name,
    email: safe.email,
    role: safe.role,
    department: safe.department,
    campus_id: safe.campusId,
    phone: safe.phone ?? '',
    contact_preference: safe.contactPreference,
    is_active: safe.status === 'active',
    created_at: safe.createdAt,
    notify_matching_items: safe.notificationPrefs.matchingItems,
    notify_claim_updates: safe.notificationPrefs.claimUpdates,
    notify_announcements: safe.notificationPrefs.announcements,
  };
}

function serializeItem(item: ItemReport, viewer?: StoredUser) {
  const isPrivilegedOrOwner = Boolean(
    viewer &&
      (viewer.role === 'admin' ||
        viewer.role === 'faculty' ||
        viewer.id === item.reporterId),
  );
  const masked = maskReporterIdentity(
    item.reporterName,
    item.reporterEmail,
    item.reporterRole,
    isPrivilegedOrOwner,
  );
  return {
    id: item.id,
    report_type: item.type,
    title: item.title,
    category: item.categoryId || item.category,
    category_name: item.category,
    description: item.description,
    image_url: item.imageUrl,
    incident_date: item.date,
    location: item.location,
    location_ref: item.locationId ?? null,
    identifying_info: isPrivilegedOrOwner ? item.identifyingInfo ?? null : null,
    storage_location: item.storageLocation ?? null,
    contact_preference: item.contactPreference,
    status: item.status,
    reporter: item.reporterId,
    reporter_display_name: masked.displayName,
    reporter_masked_email: masked.displayEmail,
    reporter_role: item.reporterRole,
    potential_matches_count: item.potentialMatchesCount ?? 0,
    recovered_at: item.recoveredAt ?? null,
    created_at: item.createdAt,
    updated_at: item.updatedAt,
  };
}

function serializeClaim(claim: Claim) {
  return {
    id: claim.id,
    item: claim.itemId,
    item_title: claim.itemTitle,
    item_report_type: claim.itemType,
    item_location: claim.itemLocation,
    item_storage_location: claim.itemStorageLocation ?? null,
    item_image_url: claim.itemImageUrl,
    claimant: claim.claimantId,
    claimant_name: claim.claimantName,
    claimant_email: claim.claimantEmail,
    claimant_role: claim.claimantRole,
    description: claim.description,
    proof_details: claim.proofDetails,
    supporting_evidence_url: claim.proofImageUrl ?? null,
    status: claim.status,
    verification_comment: claim.reviewerNote ?? null,
    reviewer_name: claim.reviewedBy ?? null,
    created_at: claim.createdAt,
    updated_at: claim.updatedAt,
    audit_logs: claim.history.map((h) => ({
      id: h.id,
      action: h.status,
      comment: h.note,
      actor_name: h.actorName,
      timestamp: h.timestamp,
    })),
  };
}

function serializeNotification(n: NotificationItem) {
  return {
    id: n.id,
    recipient: n.userId === 'all' ? null : n.userId,
    is_broadcast: n.userId === 'all',
    kind: n.kind,
    title: n.title,
    message: n.message,
    related_item_id: n.relatedItemId ?? null,
    related_claim_id: n.relatedClaimId ?? null,
    is_read: n.read,
    created_at: n.createdAt,
  };
}

function serializeMatch(match: StoredMatchRecord, viewer?: StoredUser) {
  const state = store.getState();
  const lostItem = state.items.find((i) => i.id === match.lostItemId);
  const foundItem = state.items.find((i) => i.id === match.foundItemId);
  if (!lostItem || !foundItem) return null;
  return {
    id: match.id,
    lost_item: serializeItem(lostItem, viewer),
    found_item: serializeItem(foundItem, viewer),
    score: match.score,
    match_status: match.matchStatus,
    breakdown: match.breakdown,
    created_at: match.createdAt,
  };
}

function computeMatchScore(a: ItemReport, b: ItemReport): {
  score: number;
  breakdown: Record<string, number | string>;
} {
  let score = 0;
  const breakdown: Record<string, number | string> = {};

  if (a.category === b.category) {
    score += 30;
    breakdown.category = 30;
  }
  if (
    a.location.toLowerCase() === b.location.toLowerCase() ||
    a.location.toLowerCase().includes(b.location.toLowerCase()) ||
    b.location.toLowerCase().includes(a.location.toLowerCase())
  ) {
    score += 25;
    breakdown.location = 25;
  }

  const tokensA = new Set(
    `${a.title} ${a.description}`
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 3),
  );
  const tokensB = `${b.title} ${b.description}`
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 3);
  let overlap = 0;
  for (const t of tokensB) {
    if (tokensA.has(t)) overlap += 1;
  }
  const keywordPoints = Math.min(overlap * 8, 30);
  if (keywordPoints > 0) {
    score += keywordPoints;
    breakdown.keywords = keywordPoints;
  }

  const timeA = Date.parse(a.date);
  const timeB = Date.parse(b.date);
  if (!Number.isNaN(timeA) && !Number.isNaN(timeB)) {
    const diffDays = Math.abs(timeA - timeB) / (1000 * 60 * 60 * 24);
    if (diffDays <= 3) {
      score += 15;
      breakdown.dateProximity = 15;
    } else if (diffDays <= 10) {
      score += 8;
      breakdown.dateProximity = 8;
    }
  }

  return { score: Math.min(score, 100), breakdown };
}

// ---------------------------------------------------------------------------
// Optional Reverse Proxy to Live Django Backend
// ---------------------------------------------------------------------------

function createDjangoProxyMiddleware(djangoBaseUrl: URL) {
  const client = djangoBaseUrl.protocol === 'https:' ? https : http;
  return (req: Request, res: Response) => {
    const targetUrl = new URL(req.originalUrl, djangoBaseUrl);
    const headers: http.OutgoingHttpHeaders = { ...req.headers };
    headers.host = targetUrl.host;

    const proxyReq = client.request(
      targetUrl,
      {
        method: req.method,
        headers,
      },
      (proxyRes) => {
        res.status(proxyRes.statusCode || 502);
        for (const [key, value] of Object.entries(proxyRes.headers)) {
          if (value !== undefined) {
            res.setHeader(key, value);
          }
        }
        proxyRes.pipe(res);
      },
    );

    proxyReq.on('error', (err) => {
      if (!res.headersSent) {
        res.status(502).json({
          detail: `Unable to reach Django backend at ${djangoBaseUrl.origin}: ${err.message}`,
        });
      }
    });

    req.pipe(proxyReq);
  };
}

function parseSafeDjangoUrl(raw?: string): URL | null {
  const trimmed = raw?.trim();
  if (!trimmed || /^MY_/i.test(trimmed) || trimmed.toLowerCase() === 'none') {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Express Application Setup
// ---------------------------------------------------------------------------

async function startServer() {
  const app = express();

  const parsedDjangoUrl = parseSafeDjangoUrl(process.env.DJANGO_API_URL);
  if (parsedDjangoUrl) {
    const proxy = createDjangoProxyMiddleware(parsedDjangoUrl);
    app.use('/api', proxy);
    app.use('/media', proxy);
    console.log(`Proxying /api and /media to Django backend at ${parsedDjangoUrl.origin}`);
  } else {
    if (process.env.DJANGO_API_URL?.trim()) {
      console.warn('Ignoring non-URL DJANGO_API_URL; running built-in CampusFind API server.');
    }
    app.use(express.json({ limit: '2mb' }));

    // Public item images under /media/items/<filename>
    app.get('/media/items/:filename', (req, res) => {
      const safeName = path.basename(req.params.filename);
      const resolved = path.resolve(UPLOAD_ITEMS_DIR, safeName);
      if (!resolved.startsWith(UPLOAD_ITEMS_DIR + path.sep) || !fs.existsSync(resolved)) {
        res.status(404).json({ detail: 'Image not found.' });
        return;
      }
      res.sendFile(resolved);
    });

    // Access-controlled claim evidence images under /api/media/claims/<filename>
    app.get('/api/media/claims/:filename', requireAuth, (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      const safeName = path.basename(req.params.filename);
      const resolved = path.resolve(UPLOAD_CLAIMS_DIR, safeName);
      if (!resolved.startsWith(UPLOAD_CLAIMS_DIR + path.sep) || !fs.existsSync(resolved)) {
        res.status(404).json({ detail: 'Evidence file not found.' });
        return;
      }

      const expectedUrl = `/api/media/claims/${safeName}`;
      const state = store.getState();
      const claim = state.claims.find((c) => c.proofImageUrl === expectedUrl);
      const item = claim ? state.items.find((i) => i.id === claim.itemId) : undefined;
      const isAuthorized =
        user.role === 'admin' ||
        user.role === 'faculty' ||
        (claim && claim.claimantId === user.id) ||
        (item && item.reporterId === user.id);

      if (!isAuthorized) {
        res.status(403).json({ detail: 'You do not have permission to view this evidence.' });
        return;
      }
      res.sendFile(resolved);
    });

    app.get('/api/health/', (_req, res) => {
      res.json({ status: 'ok' });
    });

    // -----------------------------------------------------------------------
    // Authentication Endpoints (/api/auth/*)
    // -----------------------------------------------------------------------

    app.post('/api/auth/register/', (req, res) => {
      const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
      const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const campusId =
        typeof req.body?.campus_id === 'string'
          ? req.body.campus_id.trim()
          : typeof req.body?.campusId === 'string'
            ? req.body.campusId.trim()
            : '';
      const department =
        typeof req.body?.department === 'string' && req.body.department.trim()
          ? req.body.department.trim()
          : 'General Studies';
      const rawRole = req.body?.role;

      if (rawRole === 'admin') {
        res.status(403).json({ detail: 'Administrator accounts cannot be self-registered.' });
        return;
      }
      const role: UserRole = rawRole === 'faculty' ? 'faculty' : 'student';

      const errors = validateRegistrationForm({ name, email, password, campusId, role });
      if (Object.keys(errors).length > 0) {
        res.status(400).json({ detail: Object.values(errors)[0], errors });
        return;
      }

      const state = store.getState();
      if (state.users.some((u) => u.email.toLowerCase() === email)) {
        res.status(409).json({ detail: 'An account with this university email already exists.' });
        return;
      }

      const newUser: StoredUser = {
        id: `user-${role}-${crypto.randomUUID().slice(0, 8)}`,
        name,
        email,
        role,
        department,
        campusId,
        contactPreference: 'email',
        status: 'active',
        createdAt: new Date().toISOString(),
        passwordHash: hashPassword(password),
        notificationPrefs: { matchingItems: true, claimUpdates: true, announcements: true },
      };

      state.users.push(newUser);
      state.notifications.unshift({
        id: `notif-${crypto.randomUUID().slice(0, 8)}`,
        userId: newUser.id,
        kind: 'announcement',
        title: 'Welcome to CampusFind',
        message:
          'Your university account is active. You can report lost or found items and track recovery claims in real time.',
        read: false,
        createdAt: new Date().toISOString(),
      });
      store.commit();

      res.status(201).json({
        user: serializeUser(newUser),
        tokens: issueTokenPair(sanitizeUser(newUser)),
      });
    });

    app.post('/api/auth/login/', (req, res) => {
      const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const requestedRole = req.body?.role as UserRole | undefined;

      if (!email || !password) {
        res.status(400).json({ detail: 'Email and password are required.' });
        return;
      }

      const state = store.getState();
      const user = state.users.find((u) => u.email.toLowerCase() === email);
      if (!user) {
        res.status(401).json({ detail: 'Invalid email or password.' });
        return;
      }
      if (user.status !== 'active') {
        res.status(403).json({ detail: 'This account has been suspended by Campus Safety.' });
        return;
      }
      if (requestedRole && user.role !== requestedRole) {
        res.status(403).json({
          detail: `This account is registered under the ${user.role} role. Switch role tab to sign in.`,
        });
        return;
      }

      if (user.role === 'admin') {
        const envMatch = verifyEnvAdminPasscode(password);
        const hashMatch = state.adminCredentialHash
          ? verifyPassword(password, state.adminCredentialHash)
          : user.passwordHash
            ? verifyPassword(password, user.passwordHash)
            : false;
        if (!envMatch && !hashMatch) {
          res.status(401).json({ detail: 'Invalid administrator credentials.' });
          return;
        }
      } else {
        if (!user.passwordHash || !verifyPassword(password, user.passwordHash)) {
          res.status(401).json({ detail: 'Invalid email or password.' });
          return;
        }
      }

      res.json({
        user: serializeUser(user),
        tokens: issueTokenPair(sanitizeUser(user)),
      });
    });

    app.post('/api/auth/token/refresh/', (req, res) => {
      const refresh = typeof req.body?.refresh === 'string' ? req.body.refresh.trim() : '';
      if (!refresh) {
        res.status(400).json({ detail: 'Refresh token is required.' });
        return;
      }
      const payload = verifyJwtToken(refresh, 'refresh');
      const state = store.getState();
      if (!payload || state.blacklistedRefreshTokens.includes(payload.jti)) {
        res.status(401).json({ detail: 'Refresh token is invalid or expired.' });
        return;
      }
      const user = state.users.find((u) => u.id === payload.sub && u.status === 'active');
      if (!user) {
        res.status(401).json({ detail: 'Account is unavailable.' });
        return;
      }

      state.blacklistedRefreshTokens.push(payload.jti);
      if (state.blacklistedRefreshTokens.length > 500) {
        state.blacklistedRefreshTokens = state.blacklistedRefreshTokens.slice(-250);
      }
      store.commit();

      res.json(issueTokenPair(sanitizeUser(user)));
    });

    app.post('/api/auth/logout/', (req, res) => {
      const refresh = typeof req.body?.refresh === 'string' ? req.body.refresh.trim() : '';
      if (refresh) {
        const payload = verifyJwtToken(refresh, 'refresh');
        if (payload && !store.getState().blacklistedRefreshTokens.includes(payload.jti)) {
          store.getState().blacklistedRefreshTokens.push(payload.jti);
          store.commit();
        }
      }
      res.json({ detail: 'Logged out successfully.' });
    });

    app.get('/api/auth/profile/', requireAuth, (req: AuthedRequest, res) => {
      res.json(serializeUser(req.currentUser!));
    });

    app.patch('/api/auth/profile/', requireAuth, (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      if (typeof req.body?.name === 'string' && req.body.name.trim().length >= 2) {
        user.name = req.body.name.trim();
      }
      if (typeof req.body?.department === 'string' && req.body.department.trim()) {
        user.department = req.body.department.trim();
      }
      if (typeof req.body?.phone === 'string') {
        user.phone = req.body.phone.trim();
      }
      const pref = req.body?.contact_preference ?? req.body?.contactPreference;
      if (pref === 'email' || pref === 'phone_and_email' || pref === 'security_desk') {
        user.contactPreference = pref;
      }
      if (req.body?.notify_matching_items !== undefined) {
        user.notificationPrefs.matchingItems = Boolean(req.body.notify_matching_items);
      }
      if (req.body?.notify_claim_updates !== undefined) {
        user.notificationPrefs.claimUpdates = Boolean(req.body.notify_claim_updates);
      }
      if (req.body?.notify_announcements !== undefined) {
        user.notificationPrefs.announcements = Boolean(req.body.notify_announcements);
      }
      store.commit();
      res.json(serializeUser(user));
    });

    app.post('/api/auth/change-password/', requireAuth, (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      const oldPassword = typeof req.body?.old_password === 'string' ? req.body.old_password : '';
      const newPassword = typeof req.body?.new_password === 'string' ? req.body.new_password : '';

      if (newPassword.length < 8) {
        res.status(400).json({ detail: 'New password must be at least 8 characters.' });
        return;
      }

      const validCurrent =
        user.role === 'admin'
          ? verifyEnvAdminPasscode(oldPassword) ||
            (store.getState().adminCredentialHash
              ? verifyPassword(oldPassword, store.getState().adminCredentialHash!)
              : user.passwordHash
                ? verifyPassword(oldPassword, user.passwordHash)
                : false)
          : Boolean(user.passwordHash && verifyPassword(oldPassword, user.passwordHash));

      if (!validCurrent) {
        res.status(400).json({ detail: 'Current password is incorrect.' });
        return;
      }

      const hashed = hashPassword(newPassword);
      user.passwordHash = hashed;
      if (user.role === 'admin') {
        store.getState().adminCredentialHash = hashed;
      }
      store.commit();
      res.json({ message: 'Password updated successfully.' });
    });

    app.post('/api/auth/password-reset/', (req, res) => {
      const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
      if (!email) {
        res.status(400).json({ detail: 'Email is required.' });
        return;
      }
      const state = store.getState();
      const user = state.users.find((u) => u.email.toLowerCase() === email && u.status === 'active');
      if (user) {
        const rawToken = crypto.randomBytes(24).toString('hex');
        const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
        state.passwordResetTokens = state.passwordResetTokens.filter(
          (t) => t.expiresAt > Date.now() && t.userId !== user.id,
        );
        state.passwordResetTokens.push({
          tokenHash,
          userId: user.id,
          expiresAt: Date.now() + 1000 * 60 * 30,
        });
        store.commit();
      }
      res.json({
        message: 'If an active account matches that email, reset instructions have been sent.',
      });
    });

    app.post('/api/auth/password-reset/confirm/', (req, res) => {
      const token = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
      const newPassword = typeof req.body?.new_password === 'string' ? req.body.new_password : '';
      if (!token || newPassword.length < 8) {
        res.status(400).json({ detail: 'Provide a valid token and an 8+ character password.' });
        return;
      }
      const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
      const state = store.getState();
      const entryIndex = state.passwordResetTokens.findIndex(
        (t) => t.tokenHash === tokenHash && t.expiresAt > Date.now(),
      );
      if (entryIndex === -1) {
        res.status(400).json({ detail: 'Invalid or expired password reset token.' });
        return;
      }
      const entry = state.passwordResetTokens[entryIndex];
      const user = state.users.find((u) => u.id === entry.userId);
      if (!user) {
        res.status(404).json({ detail: 'Account not found.' });
        return;
      }
      const hashed = hashPassword(newPassword);
      user.passwordHash = hashed;
      if (user.role === 'admin') {
        state.adminCredentialHash = hashed;
      }
      state.passwordResetTokens.splice(entryIndex, 1);
      store.commit();
      res.json({ message: 'Password has been reset. You may now sign in.' });
    });

    // -----------------------------------------------------------------------
    // Items, Categories, Locations, Search, Matching & Activity
    // -----------------------------------------------------------------------

    app.get('/api/items/summary/', (_req, res) => {
      const state = store.getState();
      const totalLost = state.items.filter((i) => i.type === 'lost').length;
      const totalFound = state.items.filter((i) => i.type === 'found').length;
      const recoveredItems = state.items.filter((i) => i.status === 'recovered').length;
      const activeClaims = state.claims.filter((c) => c.status === 'pending').length;
      const recoveryRatePercent =
        state.items.length > 0 ? Math.round((recoveredItems / state.items.length) * 100) : 0;

      res.json({
        total_items: state.items.length,
        total_lost: totalLost,
        total_found: totalFound,
        recovered_items: recoveredItems,
        active_claims: activeClaims,
        recovery_rate_percent: recoveryRatePercent,
        total_users: state.users.length,
      });
    });

    app.get('/api/items/activity/', requireAuth, (_req, res) => {
      const entries = store
        .getState()
        .activities.slice(0, 30)
        .map((a) => ({
          id: a.id,
          actor_name: a.actorName,
          actor_role: a.actorRole,
          action: a.action,
          target_title: a.targetTitle,
          target_id: a.targetId ?? null,
          timestamp: a.timestamp,
        }));
      res.json(entries);
    });

    app.get('/api/items/categories/', (_req, res) => {
      const state = store.getState();
      const results = state.categories.map((cat) => ({
        id: cat.id,
        name: cat.name,
        description: cat.description,
        item_count: state.items.filter((i) => i.category === cat.name).length,
      }));
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.post('/api/items/categories/', requireRole(['admin']), (req: AuthedRequest, res) => {
      const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
      const description =
        typeof req.body?.description === 'string' ? req.body.description.trim() : '';
      if (name.length < 2) {
        res.status(400).json({ detail: 'Category name must be at least 2 characters.' });
        return;
      }
      const state = store.getState();
      if (state.categories.some((c) => c.name.toLowerCase() === name.toLowerCase())) {
        res.status(409).json({ detail: 'Category already exists.' });
        return;
      }
      const created = {
        id: `cat-${crypto.randomUUID().slice(0, 8)}`,
        name,
        description: description || 'Campus lost and found item category.',
      };
      state.categories.push(created);
      store.commit();
      res.status(201).json({ ...created, item_count: 0 });
    });

    app.delete(
      '/api/items/categories/:id/',
      requireRole(['admin']),
      (req: AuthedRequest, res) => {
        const state = store.getState();
        const idx = state.categories.findIndex((c) => c.id === req.params.id);
        if (idx === -1) {
          res.status(404).json({ detail: 'Category not found.' });
          return;
        }
        state.categories.splice(idx, 1);
        store.commit();
        res.status(204).send();
      },
    );

    app.get('/api/items/locations/', (_req, res) => {
      const state = store.getState();
      const results = state.locations.map((loc) => ({
        id: loc.id,
        building_name: loc.buildingName,
        floor: loc.floor,
        specific_location: loc.specificLocation,
        description: loc.description,
        item_count: state.items.filter((i) =>
          i.location.toLowerCase().includes(loc.buildingName.toLowerCase()),
        ).length,
      }));
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.get('/api/items/search/', (req, res) => {
      const viewer = extractUser(req);
      const state = store.getState();

      const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
      const reportType = typeof req.query.report_type === 'string' ? req.query.report_type : '';
      const category = typeof req.query.category === 'string' ? req.query.category : '';
      const location = typeof req.query.location === 'string' ? req.query.location.trim().toLowerCase() : '';
      const dateFrom = typeof req.query.date_from === 'string' ? req.query.date_from : '';
      const status = typeof req.query.status === 'string' ? req.query.status : '';
      const ordering = typeof req.query.ordering === 'string' ? req.query.ordering : '-incident_date';
      const page = Math.max(1, Number.parseInt(String(req.query.page || '1'), 10) || 1);
      const pageSize = Math.min(
        50,
        Math.max(1, Number.parseInt(String(req.query.page_size || '9'), 10) || 9),
      );

      let filtered = state.items.filter((item) => {
        if (reportType && reportType !== 'all' && item.type !== reportType) return false;
        if (
          category &&
          category !== 'all' &&
          item.category.toLowerCase() !== category.toLowerCase() &&
          item.categoryId !== category
        ) {
          return false;
        }
        if (location && location !== 'all' && !item.location.toLowerCase().includes(location)) {
          return false;
        }
        if (status && status !== 'all' && item.status !== status) return false;
        if (dateFrom && item.date < dateFrom) return false;
        if (search) {
          const haystack = [
            item.title,
            item.description,
            item.category,
            item.location,
            item.storageLocation ?? '',
          ]
            .join(' ')
            .toLowerCase();
          if (!haystack.includes(search)) return false;
        }
        return true;
      });

      filtered = [...filtered].sort((a, b) => {
        if (ordering === 'title') return a.title.localeCompare(b.title);
        if (ordering === '-title') return b.title.localeCompare(a.title);
        const timeA = Date.parse(a.date) || Date.parse(a.createdAt) || 0;
        const timeB = Date.parse(b.date) || Date.parse(b.createdAt) || 0;
        if (ordering === 'incident_date' || ordering === 'created_at') return timeA - timeB;
        return timeB - timeA;
      });

      const count = filtered.length;
      const start = (page - 1) * pageSize;
      const paged = filtered.slice(start, start + pageSize);
      const hasNext = start + pageSize < count;
      const hasPrev = page > 1;

      res.json({
        count,
        next: hasNext ? `?page=${page + 1}&page_size=${pageSize}` : null,
        previous: hasPrev ? `?page=${page - 1}&page_size=${pageSize}` : null,
        results: paged.map((item) => serializeItem(item, viewer)),
      });
    });

    async function handleCreateReport(
      req: AuthedRequest,
      res: Response,
      reportType: 'lost' | 'found',
    ) {
      const user = req.currentUser!;
      let parsed: { body: Record<string, unknown>; files: Record<string, UploadedImageFile> };
      try {
        parsed = await parseBodyOrMultipart(req);
      } catch (err) {
        res.status(400).json({
          detail: err instanceof Error ? err.message : 'Invalid upload payload.',
        });
        return;
      }

      const { body, files } = parsed;
      const title = typeof body.title === 'string' ? body.title.trim() : '';
      const rawCat = typeof body.category === 'string' ? body.category.trim() : '';
      const description = typeof body.description === 'string' ? body.description.trim() : '';
      const date =
        typeof body.incident_date === 'string'
          ? body.incident_date.trim()
          : typeof body.date === 'string'
            ? body.date.trim()
            : '';
      const location = typeof body.location === 'string' ? body.location.trim() : '';
      const locationId =
        typeof body.location_ref === 'string' && body.location_ref.trim()
          ? body.location_ref.trim()
          : undefined;
      const identifyingInfo =
        typeof body.identifying_info === 'string' ? body.identifying_info.trim() : '';
      const storageLocation =
        typeof body.storage_location === 'string' ? body.storage_location.trim() : '';
      const rawContactPref = body.contact_preference ?? body.contactPreference;
      const contactPreference =
        rawContactPref === 'phone_and_email' || rawContactPref === 'security_desk'
          ? rawContactPref
          : 'email';

      const state = store.getState();
      const matchedCategory = state.categories.find(
        (c) => c.id === rawCat || c.name.toLowerCase() === rawCat.toLowerCase(),
      );
      const categoryName = matchedCategory ? matchedCategory.name : rawCat;
      const categoryId = matchedCategory ? matchedCategory.id : undefined;

      const errors = validateItemReportForm(
        {
          title,
          category: categoryName,
          description,
          date,
          location,
          identifyingInfo,
          storageLocation,
        },
        reportType,
      );
      if (Object.keys(errors).length > 0) {
        res.status(400).json({ detail: Object.values(errors)[0], errors });
        return;
      }

      let imageUrl =
        categoryName === 'Bags & Backpacks'
          ? '/src/assets/images/item_leather_backpack_1796128814378.jpg'
          : categoryName === 'Books & Stationery'
            ? '/src/assets/images/item_scientific_calculator_1796128816110.jpg'
            : categoryName === 'Personal Accessories'
              ? '/src/assets/images/item_insulated_bottle_1796128815809.jpg'
              : '/src/assets/images/item_macbook_pro_1796128816049.jpg';

      if (files.image) {
        imageUrl = saveUploadedImage(files.image, 'items');
      } else if (typeof body.image_url === 'string' && isValidSafeImageUrl(body.image_url)) {
        imageUrl = body.image_url.trim();
      }

      const now = new Date().toISOString();
      const newItem: ItemReport = {
        id: `item-${crypto.randomUUID().slice(0, 8)}`,
        type: reportType,
        title,
        category: categoryName,
        categoryId,
        description,
        imageUrl,
        date,
        location,
        locationId,
        identifyingInfo: reportType === 'lost' && identifyingInfo ? identifyingInfo : undefined,
        storageLocation: reportType === 'found' ? storageLocation : undefined,
        contactPreference,
        status: 'open',
        reporterId: user.id,
        reporterName: user.name,
        reporterEmail: user.email,
        reporterRole: user.role,
        potentialMatchesCount: 0,
        createdAt: now,
        updatedAt: now,
      };

      // Automatic Matching Engine
      const candidates = state.items.filter(
        (existing) =>
          existing.type !== reportType &&
          existing.status !== 'recovered' &&
          existing.status !== 'closed',
      );
      const createdMatches: StoredMatchRecord[] = [];
      for (const candidate of candidates) {
        const { score, breakdown } = computeMatchScore(newItem, candidate);
        if (score >= 45) {
          const lostItem = newItem.type === 'lost' ? newItem : candidate;
          const foundItem = newItem.type === 'found' ? newItem : candidate;
          const matchRecord: StoredMatchRecord = {
            id: `match-${crypto.randomUUID().slice(0, 8)}`,
            lostItemId: lostItem.id,
            foundItemId: foundItem.id,
            score,
            matchStatus: 'suggested',
            breakdown,
            createdAt: now,
          };
          state.matches.unshift(matchRecord);
          createdMatches.push(matchRecord);

          candidate.potentialMatchesCount = (candidate.potentialMatchesCount ?? 0) + 1;
          if (candidate.status === 'open') {
            candidate.status = 'matched';
            candidate.updatedAt = now;
          }

          state.notifications.unshift({
            id: `notif-${crypto.randomUUID().slice(0, 8)}`,
            userId: candidate.reporterId,
            kind: 'match',
            title: `Potential Match (${score}%) for ${candidate.title}`,
            message: `A new ${reportType} report "${newItem.title}" in ${newItem.location} closely matches your item.`,
            relatedItemId: newItem.id,
            read: false,
            createdAt: now,
          });
        }
      }

      if (createdMatches.length > 0) {
        newItem.status = 'matched';
        newItem.potentialMatchesCount = createdMatches.length;
        const topMatch = createdMatches[0];
        const counterpartId =
          newItem.type === 'lost' ? topMatch.foundItemId : topMatch.lostItemId;
        const counterpart = state.items.find((i) => i.id === counterpartId);
        if (counterpart) {
          state.notifications.unshift({
            id: `notif-${crypto.randomUUID().slice(0, 8)}`,
            userId: user.id,
            kind: 'match',
            title: `${createdMatches.length} Potential Match Found`,
            message: `"${counterpart.title}" in ${counterpart.location} scored ${topMatch.score}% against your report.`,
            relatedItemId: counterpart.id,
            read: false,
            createdAt: now,
          });
        }
      }

      state.items.unshift(newItem);
      state.activities.unshift({
        id: `act-${crypto.randomUUID().slice(0, 8)}`,
        actorName: user.name,
        actorRole: user.role,
        action: reportType === 'lost' ? 'Reported lost item' : 'Reported found item',
        targetTitle: newItem.title,
        targetId: newItem.id,
        timestamp: now,
      });

      store.commit();
      res.status(201).json(serializeItem(newItem, user));
    }

    app.get('/api/items/lost/', (req, res) => {
      const viewer = extractUser(req);
      const results = store
        .getState()
        .items.filter((i) => i.type === 'lost')
        .map((i) => serializeItem(i, viewer));
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.post('/api/items/lost/', requireAuth, (req: AuthedRequest, res) => {
      void handleCreateReport(req, res, 'lost');
    });

    app.get('/api/items/found/', (req, res) => {
      const viewer = extractUser(req);
      const results = store
        .getState()
        .items.filter((i) => i.type === 'found')
        .map((i) => serializeItem(i, viewer));
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.post('/api/items/found/', requireAuth, (req: AuthedRequest, res) => {
      void handleCreateReport(req, res, 'found');
    });

    app.post(
      '/api/items/found/:id/mark-recovered/',
      requireAuth,
      (req: AuthedRequest, res) => {
        const user = req.currentUser!;
        const state = store.getState();
        const item = state.items.find((i) => i.id === req.params.id && i.type === 'found');
        if (!item) {
          res.status(404).json({ detail: 'Found item report not found.' });
          return;
        }
        if (user.role !== 'admin' && user.role !== 'faculty' && item.reporterId !== user.id) {
          res.status(403).json({ detail: 'You do not have permission to mark this item recovered.' });
          return;
        }

        const now = new Date().toISOString();
        item.status = 'recovered';
        item.recoveredAt = now;
        item.updatedAt = now;
        state.activities.unshift({
          id: `act-${crypto.randomUUID().slice(0, 8)}`,
          actorName: user.name,
          actorRole: user.role,
          action: 'Marked item recovered',
          targetTitle: item.title,
          targetId: item.id,
          timestamp: now,
        });
        store.commit();
        res.json(serializeItem(item, user));
      },
    );

    app.get('/api/items/matches/', requireAuth, (req: AuthedRequest, res) => {
      const viewer = req.currentUser!;
      const itemId = typeof req.query.item_id === 'string' ? req.query.item_id.trim() : '';
      const state = store.getState();

      const filtered = state.matches.filter((m) => {
        if (itemId) {
          return m.lostItemId === itemId || m.foundItemId === itemId;
        }
        if (viewer.role === 'admin' || viewer.role === 'faculty') return true;
        const lost = state.items.find((i) => i.id === m.lostItemId);
        const found = state.items.find((i) => i.id === m.foundItemId);
        return lost?.reporterId === viewer.id || found?.reporterId === viewer.id;
      });

      const results = filtered
        .sort((a, b) => b.score - a.score)
        .map((m) => serializeMatch(m, viewer))
        .filter((x): x is NonNullable<typeof x> => x !== null);

      res.json({ count: results.length, next: null, previous: null, results });
    });

    function handleGetSingleItem(req: Request, res: Response) {
      const viewer = extractUser(req);
      const item = store.getState().items.find((i) => i.id === req.params.id);
      if (!item) {
        res.status(404).json({ detail: 'Item report not found.' });
        return;
      }
      res.json(serializeItem(item, viewer));
    }

    function handleDeleteSingleItem(req: AuthedRequest, res: Response) {
      const user = req.currentUser!;
      const state = store.getState();
      const idx = state.items.findIndex((i) => i.id === req.params.id);
      if (idx === -1) {
        res.status(404).json({ detail: 'Item report not found.' });
        return;
      }
      const item = state.items[idx];
      if (user.role !== 'admin' && item.reporterId !== user.id) {
        res
          .status(403)
          .json({ detail: 'Only the reporter or an administrator can delete this report.' });
        return;
      }
      state.items.splice(idx, 1);
      state.matches = state.matches.filter(
        (m) => m.lostItemId !== item.id && m.foundItemId !== item.id,
      );
      store.commit();
      res.status(204).send();
    }

    app.get('/api/items/lost/:id/', handleGetSingleItem);
    app.delete('/api/items/lost/:id/', requireAuth, handleDeleteSingleItem);
    app.get('/api/items/found/:id/', handleGetSingleItem);
    app.delete('/api/items/found/:id/', requireAuth, handleDeleteSingleItem);
    app.get('/api/items/:id/', handleGetSingleItem);
    app.delete('/api/items/:id/', requireAuth, handleDeleteSingleItem);

    // -----------------------------------------------------------------------
    // Claims & Recoveries (/api/claims/*)
    // -----------------------------------------------------------------------

    app.get('/api/claims/', requireAuth, (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      const state = store.getState();
      const claims =
        user.role === 'admin' || user.role === 'faculty'
          ? state.claims
          : state.claims.filter((c) => {
              if (c.claimantId === user.id) return true;
              const targetItem = state.items.find((i) => i.id === c.itemId);
              return targetItem?.reporterId === user.id;
            });
      const results = claims.map(serializeClaim);
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.get('/api/claims/my-claims/', requireAuth, (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      const results = store
        .getState()
        .claims.filter((c) => c.claimantId === user.id)
        .map(serializeClaim);
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.post('/api/claims/', requireAuth, async (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      let parsed: { body: Record<string, unknown>; files: Record<string, UploadedImageFile> };
      try {
        parsed = await parseBodyOrMultipart(req);
      } catch (err) {
        res.status(400).json({
          detail: err instanceof Error ? err.message : 'Invalid claim upload payload.',
        });
        return;
      }

      const { body, files } = parsed;
      const itemId =
        typeof body.item === 'string'
          ? body.item.trim()
          : typeof body.itemId === 'string'
            ? body.itemId.trim()
            : '';
      const description = typeof body.description === 'string' ? body.description.trim() : '';
      const proofDetails =
        typeof body.proof_details === 'string'
          ? body.proof_details.trim()
          : typeof body.proofDetails === 'string'
            ? body.proofDetails.trim()
            : '';

      const errors = validateClaimForm({ description, proofDetails });
      if (Object.keys(errors).length > 0) {
        res.status(400).json({ detail: Object.values(errors)[0], errors });
        return;
      }

      const state = store.getState();
      const item = state.items.find((i) => i.id === itemId);
      if (!item) {
        res.status(404).json({ detail: 'Target item not found.' });
        return;
      }
      if (item.status === 'recovered' || item.status === 'closed') {
        res.status(400).json({ detail: 'This item has already been recovered and closed.' });
        return;
      }
      if (
        state.claims.some(
          (c) => c.itemId === itemId && c.claimantId === user.id && c.status === 'pending',
        )
      ) {
        res.status(409).json({ detail: 'You already have a pending claim for this item.' });
        return;
      }

      let proofImageUrl: string | undefined;
      if (files.supporting_evidence) {
        proofImageUrl = saveUploadedImage(files.supporting_evidence, 'claims');
      }

      const now = new Date().toISOString();
      const claim: Claim = {
        id: `claim-${crypto.randomUUID().slice(0, 8)}`,
        itemId: item.id,
        itemTitle: item.title,
        itemType: item.type,
        itemLocation: item.location,
        itemStorageLocation: item.storageLocation,
        itemImageUrl: item.imageUrl,
        claimantId: user.id,
        claimantName: user.name,
        claimantEmail: user.email,
        claimantRole: user.role,
        description,
        proofDetails,
        proofImageUrl,
        status: 'pending',
        createdAt: now,
        updatedAt: now,
        history: [
          {
            id: `hist-${crypto.randomUUID().slice(0, 6)}`,
            status: 'submitted',
            note: 'Recovery claim submitted with proof of ownership.',
            actorName: user.name,
            timestamp: now,
          },
        ],
      };

      state.claims.unshift(claim);
      state.activities.unshift({
        id: `act-${crypto.randomUUID().slice(0, 8)}`,
        actorName: user.name,
        actorRole: user.role,
        action: 'Submitted claim for',
        targetTitle: item.title,
        targetId: item.id,
        timestamp: now,
      });
      state.notifications.unshift({
        id: `notif-${crypto.randomUUID().slice(0, 8)}`,
        userId: item.reporterId,
        kind: 'claim',
        title: `New Claim Submitted for ${item.title}`,
        message: `${user.name} submitted ownership proof for review.`,
        relatedItemId: item.id,
        relatedClaimId: claim.id,
        read: false,
        createdAt: now,
      });
      store.commit();

      res.status(201).json(serializeClaim(claim));
    });

    function handleClaimDecision(
      req: AuthedRequest,
      res: Response,
      decision: 'approved' | 'rejected',
    ) {
      const reviewer = req.currentUser!;
      const comment =
        typeof req.body?.verification_comment === 'string'
          ? req.body.verification_comment.trim()
          : typeof req.body?.reviewerNote === 'string'
            ? req.body.reviewerNote.trim()
            : '';

      const state = store.getState();
      const claim = state.claims.find((c) => c.id === req.params.id);
      if (!claim) {
        res.status(404).json({ detail: 'Claim not found.' });
        return;
      }
      if (claim.status !== 'pending') {
        res.status(400).json({ detail: `Claim has already been ${claim.status}.` });
        return;
      }

      const now = new Date().toISOString();
      const resolvedNote =
        comment ||
        (decision === 'approved'
          ? 'Ownership proof verified. Ready for pickup.'
          : 'Ownership proof did not match item records.');

      claim.status = decision;
      claim.reviewerNote = resolvedNote;
      claim.reviewedBy = reviewer.name;
      claim.updatedAt = now;
      claim.history.push({
        id: `hist-${crypto.randomUUID().slice(0, 6)}`,
        status: decision,
        note: resolvedNote,
        actorName: reviewer.name,
        timestamp: now,
      });

      const item = state.items.find((i) => i.id === claim.itemId);
      if (item && decision === 'approved') {
        item.status = 'recovered';
        item.recoveredAt = now;
        item.updatedAt = now;

        state.recoveryRecords.unshift({
          id: `rec-${crypto.randomUUID().slice(0, 8)}`,
          itemId: item.id,
          itemTitle: item.title,
          claimantId: claim.claimantId,
          claimantName: claim.claimantName,
          verifiedById: reviewer.id,
          verifiedByName: reviewer.name,
          recoveryDate: now,
          recoveryNotes: resolvedNote,
        });
      }

      state.activities.unshift({
        id: `act-${crypto.randomUUID().slice(0, 8)}`,
        actorName: reviewer.name,
        actorRole: reviewer.role,
        action: decision === 'approved' ? 'Approved claim for' : 'Rejected claim for',
        targetTitle: claim.itemTitle,
        targetId: claim.itemId,
        timestamp: now,
      });

      state.notifications.unshift({
        id: `notif-${crypto.randomUUID().slice(0, 8)}`,
        userId: claim.claimantId,
        kind: decision === 'approved' ? 'recovery' : 'claim',
        title:
          decision === 'approved'
            ? `Claim Approved: ${claim.itemTitle}`
            : `Claim Decision: ${claim.itemTitle}`,
        message: resolvedNote,
        relatedItemId: claim.itemId,
        relatedClaimId: claim.id,
        read: false,
        createdAt: now,
      });

      store.commit();
      res.json(serializeClaim(claim));
    }

    app.post(
      '/api/claims/:id/approve/',
      requireRole(['admin', 'faculty']),
      (req: AuthedRequest, res) => {
        handleClaimDecision(req, res, 'approved');
      },
    );

    app.post(
      '/api/claims/:id/reject/',
      requireRole(['admin', 'faculty']),
      (req: AuthedRequest, res) => {
        handleClaimDecision(req, res, 'rejected');
      },
    );

    app.get(
      '/api/claims/recoveries/',
      requireRole(['admin', 'faculty']),
      (_req, res) => {
        const results = store.getState().recoveryRecords.map((r) => ({
          id: r.id,
          item: r.itemId,
          item_title: r.itemTitle,
          claimant: r.claimantId,
          claimant_name: r.claimantName,
          verified_by: r.verifiedById,
          verified_by_name: r.verifiedByName,
          recovery_date: r.recoveryDate,
          recovery_notes: r.recoveryNotes,
        }));
        res.json({ count: results.length, next: null, previous: null, results });
      },
    );

    // -----------------------------------------------------------------------
    // Notifications (/api/notifications/*)
    // -----------------------------------------------------------------------

    app.get('/api/notifications/', requireAuth, (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      const results = store
        .getState()
        .notifications.filter((n) => n.userId === user.id || n.userId === 'all')
        .map(serializeNotification);
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.post('/api/notifications/:id/read/', requireAuth, (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      const notif = store
        .getState()
        .notifications.find(
          (n) => n.id === req.params.id && (n.userId === user.id || n.userId === 'all'),
        );
      if (!notif) {
        res.status(404).json({ detail: 'Notification not found.' });
        return;
      }
      notif.read = true;
      store.commit();
      res.json(serializeNotification(notif));
    });

    app.post('/api/notifications/mark-all-read/', requireAuth, (req: AuthedRequest, res) => {
      const user = req.currentUser!;
      for (const notif of store.getState().notifications) {
        if (notif.userId === user.id || notif.userId === 'all') {
          notif.read = true;
        }
      }
      store.commit();
      res.json({ success: true });
    });

    app.post(
      '/api/notifications/announcements/',
      requireRole(['admin']),
      (req: AuthedRequest, res) => {
        const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
        const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
        if (title.length < 4 || message.length < 10) {
          res.status(400).json({ detail: 'Provide a clear announcement title and message.' });
          return;
        }
        const notif: NotificationItem = {
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          userId: 'all',
          kind: 'announcement',
          title,
          message,
          read: false,
          createdAt: new Date().toISOString(),
        };
        store.getState().notifications.unshift(notif);
        store.commit();
        res.status(201).json(serializeNotification(notif));
      },
    );

    // -----------------------------------------------------------------------
    // Admin Dashboard, Analytics, User & Report Governance (/api/admin/*)
    // -----------------------------------------------------------------------

    app.get('/api/admin/dashboard/', requireRole(['admin']), (req: AuthedRequest, res) => {
      const viewer = req.currentUser!;
      const state = store.getState();
      const totalLost = state.items.filter((i) => i.type === 'lost').length;
      const totalFound = state.items.filter((i) => i.type === 'found').length;
      const recoveredItems = state.items.filter((i) => i.status === 'recovered').length;
      const pendingClaims = state.claims.filter((c) => c.status === 'pending');

      res.json({
        summary: {
          total_users: state.users.length,
          active_users: state.users.filter((u) => u.status === 'active').length,
          total_lost_items: totalLost,
          total_found_items: totalFound,
          open_items: state.items.filter((i) => i.status === 'open' || i.status === 'active')
            .length,
          matched_items: state.items.filter((i) => i.status === 'matched').length,
          recovered_items: recoveredItems,
          pending_claims: pendingClaims.length,
          approved_claims: state.claims.filter((c) => c.status === 'approved').length,
          rejected_claims: state.claims.filter((c) => c.status === 'rejected').length,
          recovery_rate_percent:
            state.items.length > 0 ? Math.round((recoveredItems / state.items.length) * 100) : 0,
        },
        recent_items: state.items.slice(0, 8).map((i) => serializeItem(i, viewer)),
        pending_claims_queue: pendingClaims.map(serializeClaim),
      });
    });

    app.get('/api/admin/analytics/', requireRole(['admin']), (_req, res) => {
      const state = store.getState();
      const totalLost = state.items.filter((i) => i.type === 'lost').length;
      const totalFound = state.items.filter((i) => i.type === 'found').length;
      const recoveredItems = state.items.filter((i) => i.status === 'recovered').length;

      const usersByRole: Record<string, number> = { student: 0, faculty: 0, admin: 0 };
      for (const u of state.users) {
        usersByRole[u.role] = (usersByRole[u.role] || 0) + 1;
      }

      const monthMap = new Map<string, { lost: number; found: number; recovered: number }>();
      const catMap = new Map<
        string,
        { categoryId: string; category: string; lost: number; found: number; total: number }
      >();
      const locMap = new Map<string, { lost: number; found: number; total: number }>();

      for (const item of state.items) {
        const monthKey = item.date ? item.date.slice(0, 7) : item.createdAt.slice(0, 7);
        const mEntry = monthMap.get(monthKey) ?? { lost: 0, found: 0, recovered: 0 };
        if (item.type === 'lost') mEntry.lost += 1;
        else mEntry.found += 1;
        if (item.status === 'recovered') mEntry.recovered += 1;
        monthMap.set(monthKey, mEntry);

        const cEntry = catMap.get(item.category) ?? {
          categoryId: item.categoryId || item.category,
          category: item.category,
          lost: 0,
          found: 0,
          total: 0,
        };
        if (item.type === 'lost') cEntry.lost += 1;
        else cEntry.found += 1;
        cEntry.total += 1;
        catMap.set(item.category, cEntry);

        const lEntry = locMap.get(item.location) ?? { lost: 0, found: 0, total: 0 };
        if (item.type === 'lost') lEntry.lost += 1;
        else lEntry.found += 1;
        lEntry.total += 1;
        locMap.set(item.location, lEntry);
      }

      res.json({
        totals: {
          total_registered_users: state.users.length,
          users_by_role: usersByRole,
          total_lost_items: totalLost,
          total_found_items: totalFound,
          pending_claims: state.claims.filter((c) => c.status === 'pending').length,
          approved_claims: state.claims.filter((c) => c.status === 'approved').length,
          rejected_claims: state.claims.filter((c) => c.status === 'rejected').length,
          recovered_items: recoveredItems,
          recovery_rate_percent:
            state.items.length > 0 ? Math.round((recoveredItems / state.items.length) * 100) : 0,
        },
        monthly_statistics: Array.from(monthMap.entries())
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([month, counts]) => ({ month, ...counts })),
        most_frequently_lost_categories: Array.from(catMap.values())
          .sort((a, b) => b.total - a.total)
          .map((c) => ({
            category_id: c.categoryId,
            category: c.category,
            lost_count: c.lost,
            found_count: c.found,
            total_count: c.total,
          })),
        top_locations: Array.from(locMap.entries())
          .sort(([, a], [, b]) => b.total - a.total)
          .map(([location, counts]) => ({
            location,
            lost_count: counts.lost,
            found_count: counts.found,
            total: counts.total,
          })),
      });
    });

    app.get('/api/admin/users/', requireRole(['admin']), (_req, res) => {
      const results = store.getState().users.map(serializeUser);
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.patch('/api/admin/users/:id/', requireRole(['admin']), (req: AuthedRequest, res) => {
      const state = store.getState();
      const target = state.users.find((u) => u.id === req.params.id);
      if (!target) {
        res.status(404).json({ detail: 'User not found.' });
        return;
      }
      if (
        req.body?.role === 'student' ||
        req.body?.role === 'faculty' ||
        req.body?.role === 'admin'
      ) {
        target.role = req.body.role;
      }
      if (typeof req.body?.is_active === 'boolean') {
        if (target.id === req.currentUser!.id && !req.body.is_active) {
          res.status(400).json({ detail: 'You cannot suspend your own active admin session.' });
          return;
        }
        target.status = req.body.is_active ? 'active' : 'suspended';
      }
      store.commit();
      res.json(serializeUser(target));
    });

    app.get('/api/admin/reports/', requireRole(['admin']), (req: AuthedRequest, res) => {
      const viewer = req.currentUser!;
      const results = store.getState().items.map((i) => serializeItem(i, viewer));
      res.json({ count: results.length, next: null, previous: null, results });
    });

    app.patch('/api/admin/reports/:id/', requireRole(['admin']), (req: AuthedRequest, res) => {
      const viewer = req.currentUser!;
      const item = store.getState().items.find((i) => i.id === req.params.id);
      if (!item) {
        res.status(404).json({ detail: 'Report not found.' });
        return;
      }
      const allowedStatuses: ItemStatus[] = [
        'open',
        'active',
        'matched',
        'claimed',
        'recovered',
        'closed',
      ];
      if (allowedStatuses.includes(req.body?.status)) {
        item.status = req.body.status as ItemStatus;
        if (item.status === 'recovered' && !item.recoveredAt) {
          item.recoveredAt = new Date().toISOString();
        }
      }
      if (typeof req.body?.storage_location === 'string') {
        item.storageLocation = req.body.storage_location.trim();
      }
      item.updatedAt = new Date().toISOString();
      store.commit();
      res.json(serializeItem(item, viewer));
    });

    app.delete('/api/admin/reports/:id/', requireRole(['admin']), (req: AuthedRequest, res) => {
      const state = store.getState();
      const idx = state.items.findIndex((i) => i.id === req.params.id);
      if (idx === -1) {
        res.status(404).json({ detail: 'Report not found.' });
        return;
      }
      const [removed] = state.items.splice(idx, 1);
      state.matches = state.matches.filter(
        (m) => m.lostItemId !== removed.id && m.foundItemId !== removed.id,
      );
      store.commit();
      res.status(204).send();
    });
  }

  // Vite middleware or static build serving
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CampusFind server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start CampusFind server:', err);
  process.exit(1);
});
