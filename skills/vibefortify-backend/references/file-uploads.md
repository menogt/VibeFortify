# Secure File Uploads & Execution Isolation

## Threat Model
- **RCE & polyglot files:** Double extensions (`avatar.php.jpg`) or GIF/JPEG headers prepended to scripts.
- **Stored XSS:** Uploading `.svg` or `.html`, or serving untrusted `.pdf` with `Content-Disposition: inline` on your main application origin.
- **Storage & RAM DoS:** Issuing presigned S3 PUT URLs without enforcing `ContentLength` lets an attacker declare `1 KB` and upload `5 GB`, crashing your processing worker with OOM. Decompression bombs (tiny PNG decompressing to 20,000×20,000 RGBA) exhaust RAM just as fast.
- **Header injection & IDOR:** Interpolating raw `originalFilename` into `Content-Disposition`, or letting clients pass arbitrary `fileKey` values to `/api/uploads/process`.

## Defense-in-Depth Architecture

1. **Direct-to-Quarantine Presigned POST (Size-Enforced at S3/R2)**
   - Never accept raw untrusted uploads through your primary app server if object storage is available.
   - Use **S3 Presigned POST** with `["content-length-range", 1, maxBytes]` and exact `Content-Type`, targeting a **private quarantine bucket** (distinct from the clean serving bucket) with a lifecycle rule auto-deleting unprocessed objects after 24 hours.
   - Persist a `pending_upload` record in DB (`id`, `userId`, `quarantineKey`, `expectedMime`, `maxBytes`, `purpose`) and **never accept `s3Key` from the client** during processing.
2. **Server-Side Head Check + Strict Magic Byte Validation**
   - Call `HeadObjectCommand` first to verify `ContentLength <= maxBytes` *before* streaming into memory.
   - Validate full magic byte signatures (including **both** `RIFF` at offset 0 and `WEBP` at offset 8 for WebP; reject SVG/HTML completely).
   - Derive the stored extension solely from the **detected** MIME type—never the user's filename.
3. **Destructive Sanitization by Type**
   - **Images (JPEG/PNG/WebP/GIF):** Re-encode from raw pixel data via Sharp (`limitInputPixels` capped tightly, e.g., `64_000_000` = 8000×8000, `sequentialRead: true`, metadata stripped by default). Always discard the original.
   - **PDFs / Documents:** Do **not** pass PDFs to Sharp. Run malware scanning (AWS GuardDuty Malware Protection for S3, ClamAV, or isolated scanner worker), optionally flatten/sanitize PDFs, and **always** serve with `Content-Disposition: attachment`.
4. **Isolated Sandbox Serving Origin**
   - Store clean files in a **separate bucket** with public access blocked, SSE-S3/SSE-KMS enabled, served strictly via CDN on a **separate domain** (e.g., `files.yourdomain-usercontent.com`) so no cookies or DOM origin are shared with your app.
   - Set response headers: `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and `Content-Disposition: attachment` for non-images.

---

## Production Reference Implementation (Strict TypeScript)

### `lib/magic-bytes.ts`
```ts
export type AllowedMime =
  | 'image/jpeg'
  | 'image/png'
  | 'image/gif'
  | 'image/webp'
  | 'application/pdf';

export type UploadPurpose = 'avatar' | 'document' | 'attachment';

export const ALLOWED_MIMES_BY_PURPOSE: Record<UploadPurpose, readonly AllowedMime[]> = {
  avatar: ['image/jpeg', 'image/png', 'image/webp'],
  document: ['application/pdf'],
  attachment: ['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'application/pdf'],
};

export const MAX_BYTES_BY_PURPOSE: Record<UploadPurpose, number> = {
  avatar: 5 * 1024 * 1024,       // 5 MB
  document: 25 * 1024 * 1024,    // 25 MB
  attachment: 10 * 1024 * 1024,  // 10 MB
};

const EXT_BY_MIME: Record<AllowedMime, string> = {
  'image/jpeg': '.jpg',
  'image/png': '.png',
  'image/gif': '.gif',
  'image/webp': '.webp',
  'application/pdf': '.pdf',
};

function matchesAt(buf: Buffer, offset: number, bytes: readonly number[]): boolean {
  if (buf.length < offset + bytes.length) return false;
  for (let i = 0; i < bytes.length; i++) {
    if (buf[offset + i] !== bytes[i]) return false;
  }
  return true;
}

export function detectAllowedMime(buffer: Buffer): AllowedMime | null {
  if (matchesAt(buffer, 0, [0xff, 0xd8, 0xff])) return 'image/jpeg';
  if (matchesAt(buffer, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'image/png';
  if (
    matchesAt(buffer, 0, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) ||
    matchesAt(buffer, 0, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])
  ) {
    return 'image/gif';
  }
  // WebP MUST match BOTH "RIFF" at offset 0 AND "WEBP" at offset 8 (excludes WAV/AVI)
  if (
    matchesAt(buffer, 0, [0x52, 0x49, 0x46, 0x46]) &&
    matchesAt(buffer, 8, [0x57, 0x45, 0x42, 0x50])
  ) {
    return 'image/webp';
  }
  if (matchesAt(buffer, 0, [0x25, 0x50, 0x44, 0x46, 0x2d])) return 'application/pdf'; // %PDF-
  return null;
}

export function getSafeExtension(mime: AllowedMime): string {
  return EXT_BY_MIME[mime];
}

/**
 * Strips path separators, quotes, control chars, and non-ASCII from display filenames
 * so Content-Disposition headers can never be injected.
 */
export function sanitizeDisplayFilename(raw: string): string {
  return raw
    .replace(/[\r\n"\\/;:\0<>|*?]/g, '')
    .replace(/[^\x20-\x7e]/g, '')
    .trim()
    .slice(0, 80) || 'file';
}
```

### `lib/image-processor.ts`
```ts
import sharp from 'sharp';
import type { AllowedMime, UploadPurpose } from './magic-bytes';

// Cap concurrent native libvips jobs to prevent memory spikes
sharp.concurrency(2);

export interface ProcessedImage {
  buffer: Buffer;
  mimeType: 'image/jpeg' | 'image/png' | 'image/webp';
  width: number;
  height: number;
  size: number;
}

const MAX_INPUT_PIXELS = 64_000_000; // ~8000x8000 max (defends against decompression bombs)

export async function reencodeImage(
  inputBuffer: Buffer,
  detectedMime: Exclude<AllowedMime, 'application/pdf'>,
  purpose: UploadPurpose
): Promise<ProcessedImage> {
  const pipeline = sharp(inputBuffer, {
    failOn: 'error',
    sequentialRead: true,
    limitInputPixels: MAX_INPUT_PIXELS,
  });

  const meta = await pipeline.metadata();
  if (!meta.width || !meta.height) {
    throw new Error('Invalid image dimensions');
  }
  if (purpose === 'avatar' && (meta.width > 4096 || meta.height > 4096)) {
    throw new Error('Avatar dimensions exceed 4096px');
  }

  // Sharp strips EXIF/XMP/ICC metadata by default unless .withMetadata() is called
  if (detectedMime === 'image/jpeg') {
    const { data, info } = await pipeline
      .jpeg({ quality: purpose === 'avatar' ? 85 : 80, mozjpeg: true, progressive: true, force: true })
      .toBuffer({ resolveWithObject: true });
    return { buffer: data, mimeType: 'image/jpeg', width: info.width, height: info.height, size: data.length };
  }

  if (detectedMime === 'image/webp') {
    const { data, info } = await pipeline
      .webp({ quality: purpose === 'avatar' ? 85 : 80, effort: 4, force: true })
      .toBuffer({ resolveWithObject: true });
    return { buffer: data, mimeType: 'image/webp', width: info.width, height: info.height, size: data.length };
  }

  // PNG and GIF re-encoded to static PNG to eliminate embedded payloads/polyglots
  const { data, info } = await pipeline
    .png({ compressionLevel: 9, palette: false, force: true })
    .toBuffer({ resolveWithObject: true });
  return { buffer: data, mimeType: 'image/png', width: info.width, height: info.height, size: data.length };
}
```

### `lib/storage-service.ts` (Presigned POST + Separate Quarantine/Clean Buckets)
```ts
import crypto from 'node:crypto';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { createPresignedPost } from '@aws-sdk/s3-presigned-post';
import { db } from './database';
import { reencodeImage } from './image-processor';
import {
  ALLOWED_MIMES_BY_PURPOSE,
  type AllowedMime,
  MAX_BYTES_BY_PURPOSE,
  type UploadPurpose,
  detectAllowedMime,
  getSafeExtension,
  sanitizeDisplayFilename,
} from './magic-bytes';

const s3 = new S3Client({ region: process.env.AWS_REGION! });
const QUARANTINE_BUCKET = process.env.S3_QUARANTINE_BUCKET!;
const CLEAN_BUCKET = process.env.S3_CLEAN_BUCKET!;
const SANDBOX_CDN_DOMAIN = process.env.SANDBOX_CDN_DOMAIN!; // Separate origin from app domain

export async function createQuarantineUpload(params: {
  userId: string;
  originalFilename: string;
  mimeType: AllowedMime;
  purpose: UploadPurpose;
}) {
  const allowed = ALLOWED_MIMES_BY_PURPOSE[params.purpose];
  if (!allowed.includes(params.mimeType)) {
    throw new Error('Unsupported file type for this purpose');
  }

  const maxBytes = MAX_BYTES_BY_PURPOSE[params.purpose];
  const uploadId = crypto.randomUUID();
  const ext = getSafeExtension(params.mimeType);
  const quarantineKey = `quarantine/${params.userId}/${uploadId}${ext}`;

  // Presigned POST enforces content-length-range at S3 before bytes hit your server
  const presigned = await createPresignedPost(s3, {
    Bucket: QUARANTINE_BUCKET,
    Key: quarantineKey,
    Expires: 60,
    Conditions: [
      ['content-length-range', 1, maxBytes],
      ['eq', '$Content-Type', params.mimeType],
    ],
    Fields: { 'Content-Type': params.mimeType },
  });

  await db.pendingUpload.create({
    data: {
      id: uploadId,
      userId: params.userId,
      quarantineKey,
      declaredMime: params.mimeType,
      originalFilename: sanitizeDisplayFilename(params.originalFilename),
      purpose: params.purpose,
      maxBytes,
    },
  });

  return { uploadId, url: presigned.url, fields: presigned.fields, expiresIn: 60 };
}

export async function finalizeUpload(params: {
  userId: string;
  uploadId: string;
  scanMalware: (buf: Buffer) => Promise<{ clean: boolean }>;
}) {
  // Look up server-side record scoped by userId (prevents client key tampering & IDOR)
  const pending = await db.pendingUpload.findFirst({
    where: { id: params.uploadId, userId: params.userId },
  });
  if (!pending) throw new Error('Upload record not found');

  try {
    // 1. Verify actual stored size BEFORE downloading into RAM
    const head = await s3.send(
      new HeadObjectCommand({ Bucket: QUARANTINE_BUCKET, Key: pending.quarantineKey })
    );
    if (!head.ContentLength || head.ContentLength > pending.maxBytes) {
      throw new Error('Uploaded file exceeds allowed size');
    }

    const obj = await s3.send(
      new GetObjectCommand({ Bucket: QUARANTINE_BUCKET, Key: pending.quarantineKey })
    );
    const rawBuffer = Buffer.from(await obj.Body!.transformToByteArray());

    // 2. Verify magic bytes match declared MIME
    const detectedMime = detectAllowedMime(rawBuffer);
    if (!detectedMime || detectedMime !== pending.declaredMime) {
      throw new Error('Magic byte signature mismatch');
    }

    // 3. Malware scan hook (ClamAV / GuardDuty / isolated scanner)
    const scan = await params.scanMalware(rawBuffer);
    if (!scan.clean) {
      throw new Error('File failed malware scan');
    }

    // 4. Branch cleanly: re-encode images via Sharp; isolate PDFs as attachment-only
    let finalBuffer: Buffer;
    let finalMime: AllowedMime;
    let width: number | null = null;
    let height: number | null = null;

    if (detectedMime === 'application/pdf') {
      finalBuffer = rawBuffer;
      finalMime = 'application/pdf';
    } else {
      const processed = await reencodeImage(rawBuffer, detectedMime, pending.purpose as UploadPurpose);
      finalBuffer = processed.buffer;
      finalMime = processed.mimeType;
      width = processed.width;
      height = processed.height;
    }

    const cleanKey = `clean/${params.userId}/${crypto.randomUUID()}${getSafeExtension(finalMime)}`;
    const disposition =
      finalMime === 'application/pdf'
        ? `attachment; filename="${sanitizeDisplayFilename(pending.originalFilename)}"`
        : 'inline';

    await s3.send(
      new PutObjectCommand({
        Bucket: CLEAN_BUCKET,
        Key: cleanKey,
        Body: finalBuffer,
        ContentType: finalMime,
        ContentDisposition: disposition,
        CacheControl: 'public, max-age=31536000, immutable',
        ServerSideEncryption: 'AES256',
      })
    );

    return await db.file.create({
      data: {
        id: crypto.randomUUID(),
        userId: params.userId,
        cleanKey,
        originalFilename: pending.originalFilename,
        mimeType: finalMime,
        size: finalBuffer.length,
        width,
        height,
        purpose: pending.purpose,
        cdnUrl: `https://${SANDBOX_CDN_DOMAIN}/${cleanKey}`,
      },
    });
  } finally {
    // Always delete quarantine object and pending record (success or failure)
    await s3
      .send(new DeleteObjectCommand({ Bucket: QUARANTINE_BUCKET, Key: pending.quarantineKey }))
      .catch(() => undefined);
    await db.pendingUpload.delete({ where: { id: pending.id } }).catch(() => undefined);
  }
}
```
