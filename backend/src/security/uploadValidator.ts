import path from 'node:path';
import crypto from 'node:crypto';
import AdmZip from 'adm-zip';
import { config } from '../config.js';

export interface ValidatedSourceFile {
  path: string;
  content: string;
  sizeBytes: number;
  sha256: string;
}

const BINARY_EXTENSIONS = new Set([
  '.exe', '.dll', '.so', '.dylib', '.bin', '.obj', '.o', '.a', '.lib',
  '.class', '.jar', '.war', '.pyc', '.pyo', '.wasm',
  '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp', '.ico', '.svgz',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.mp3', '.mp4', '.avi', '.mov', '.mkv', '.wav', '.flac',
  '.zip', '.tar', '.gz', '.bz2', '.7z', '.rar', '.xz',
  '.woff', '.woff2', '.ttf', '.eot', '.otf', '.sqlite', '.db',
]);

const SKIPPED_ARCHIVE_DIRS = ['__MACOSX/', '.git/', 'node_modules/', '.venv/', 'venv/', 'dist/', 'build/'];

export class UploadValidationError extends Error {
  statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.statusCode = statusCode;
  }
}

export function sanitizeRelativePath(rawPath: string): string {
  if (!rawPath || rawPath.includes('\0')) {
    throw new UploadValidationError('Invalid file path containing null bytes or empty name.');
  }
  const normalizedSlashes = rawPath.replace(/\\/g, '/').trim();
  if (normalizedSlashes.startsWith('/') || /^[a-zA-Z]:/.test(normalizedSlashes)) {
    throw new UploadValidationError(`Absolute paths are not permitted: ${rawPath}`);
  }
  const clean = path.posix.normalize(normalizedSlashes);
  if (!clean || clean === '.' || clean === '..' || clean.startsWith('../') || clean.includes('/../')) {
    throw new UploadValidationError(`Path traversal detected and rejected: ${rawPath}`);
  }
  return clean;
}

function isBinaryBuffer(buf: Buffer, filePath: string): boolean {
  const ext = path.posix.extname(filePath.toLowerCase());
  if (BINARY_EXTENSIONS.has(ext)) return true;
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export function validateUploadedFiles(files: Express.Multer.File[]): {
  sourceType: 'single_file' | 'multi_file' | 'zip_archive';
  projectName: string;
  validatedFiles: ValidatedSourceFile[];
  skippedFiles: Array<{ path: string; reason: string }>;
} {
  if (!files || files.length === 0) {
    throw new UploadValidationError('No source files or archive were uploaded.');
  }

  const isZipUpload =
    files.length === 1 &&
    (files[0].originalname.toLowerCase().endsWith('.zip') ||
      files[0].mimetype === 'application/zip' ||
      files[0].mimetype === 'application/x-zip-compressed');

  const validatedFiles: ValidatedSourceFile[] = [];
  const skippedFiles: Array<{ path: string; reason: string }> = [];
  let totalBytes = 0;

  if (isZipUpload) {
    const zipFile = files[0];
    if (zipFile.size === 0) {
      throw new UploadValidationError('Uploaded ZIP archive is empty.');
    }
    if (zipFile.size > config.maxTotalUploadBytes) {
      throw new UploadValidationError(
        `ZIP archive exceeds maximum total upload limit of ${(config.maxTotalUploadBytes / (1024 * 1024)).toFixed(0)} MiB.`,
        413
      );
    }

    let zip: AdmZip;
    try {
      zip = new AdmZip(zipFile.buffer);
    } catch {
      throw new UploadValidationError('Invalid or corrupted ZIP archive.');
    }

    const entries = zip.getEntries();
    if (entries.length > 350) {
      throw new UploadValidationError('ZIP archive contains too many entries (maximum 350 allowed).', 413);
    }

    for (const entry of entries) {
      if (entry.isDirectory) continue;

      const rawName = entry.entryName;
      if (SKIPPED_ARCHIVE_DIRS.some((prefix) => rawName.includes(prefix))) {
        continue;
      }

      const cleanPath = sanitizeRelativePath(rawName);
      const declaredSize = entry.header.size;
      const compressedSize = Math.max(entry.header.compressedSize, 1);

      if (declaredSize > config.maxFileBytes) {
        throw new UploadValidationError(
          `Archive entry '${cleanPath}' exceeds individual file size limit of 1 MiB.`,
          413
        );
      }

      if (declaredSize / compressedSize > 100 && declaredSize > 1024 * 100) {
        throw new UploadValidationError(
          `Suspicious compression ratio detected in '${cleanPath}' (possible ZIP bomb rejected).`,
          400
        );
      }

      const data = entry.getData();
      if (data.length > config.maxFileBytes) {
        throw new UploadValidationError(
          `Extracted file '${cleanPath}' exceeds individual file size limit of 1 MiB.`,
          413
        );
      }

      if (data.length === 0) {
        skippedFiles.push({ path: cleanPath, reason: 'Empty file' });
        continue;
      }

      if (isBinaryBuffer(data, cleanPath)) {
        skippedFiles.push({ path: cleanPath, reason: 'Unsupported binary file rejected' });
        continue;
      }

      totalBytes += data.length;
      if (totalBytes > config.maxTotalUploadBytes) {
        throw new UploadValidationError(
          'Extracted project exceeds total upload limit of 10 MiB (possible ZIP bomb rejected).',
          413
        );
      }

      validatedFiles.push({
        path: cleanPath,
        content: data.toString('utf-8'),
        sizeBytes: data.length,
        sha256: crypto.createHash('sha256').update(data).digest('hex'),
      });
    }

    if (validatedFiles.length === 0) {
      throw new UploadValidationError(
        'ZIP archive contained no scannable non-empty source code or configuration files.'
      );
    }

    return {
      sourceType: 'zip_archive',
      projectName: zipFile.originalname.replace(/\.zip$/i, '') || 'uploaded-project',
      validatedFiles,
      skippedFiles,
    };
  }

  // Single or multi-file upload
  for (const file of files) {
    const cleanPath = sanitizeRelativePath(file.originalname);
    if (file.size > config.maxFileBytes) {
      throw new UploadValidationError(
        `File '${cleanPath}' exceeds maximum individual file limit of 1 MiB.`,
        413
      );
    }
    if (file.size === 0 || file.buffer.length === 0) {
      throw new UploadValidationError(`Uploaded file '${cleanPath}' is empty.`);
    }
    if (isBinaryBuffer(file.buffer, cleanPath)) {
      throw new UploadValidationError(
        `Unsupported binary file rejected: '${cleanPath}'. Only source code and text configuration files are allowed.`
      );
    }

    totalBytes += file.buffer.length;
    if (totalBytes > config.maxTotalUploadBytes) {
      throw new UploadValidationError(
        'Total upload size exceeds maximum aggregate limit of 10 MiB.',
        413
      );
    }

    validatedFiles.push({
      path: cleanPath,
      content: file.buffer.toString('utf-8'),
      sizeBytes: file.buffer.length,
      sha256: crypto.createHash('sha256').update(file.buffer).digest('hex'),
    });
  }

  return {
    sourceType: validatedFiles.length === 1 ? 'single_file' : 'multi_file',
    projectName:
      validatedFiles.length === 1
        ? validatedFiles[0].path
        : `${validatedFiles.length} Source Files`,
    validatedFiles,
    skippedFiles,
  };
}
