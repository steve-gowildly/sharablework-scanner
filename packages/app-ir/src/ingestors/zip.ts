import { inflateRawSync } from 'node:zlib';

export interface ZipEntry {
	path: string;
	data: Uint8Array;
}

export interface ExtractZipOptions {
	maxFiles?: number;
	maxTotalBytes?: number;
	maxFileBytes?: number;
}

const EOCD_SIG = 0x06054b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

/** Normalize a ZIP entry path and reject directory traversal ("zip slip"). */
function sanitizeZipPath(raw: string): string | null {
	const normalized = raw.replace(/\\/g, '/').replace(/^\/+/, '');
	if (!normalized || normalized.endsWith('/')) return null;
	const parts = normalized.split('/');
	const safe: string[] = [];
	for (const part of parts) {
		if (!part || part === '.') continue;
		if (part === '..') return null;
		safe.push(part);
	}
	return safe.length ? safe.join('/') : null;
}

/**
 * Pure-Node ZIP archive extractor supporting STORE (0) and DEFLATE (8) entries,
 * with built-in zip-slip path rejection and zip-bomb uncompressed size caps.
 */
export function extractZipEntries(bytes: Uint8Array, opts: ExtractZipOptions = {}): ZipEntry[] {
	const maxFiles = opts.maxFiles ?? 1_500;
	const maxTotalBytes = opts.maxTotalBytes ?? 30 * 1024 * 1024;
	const maxFileBytes = opts.maxFileBytes ?? 2 * 1024 * 1024;

	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

	// Locate End of Central Directory (EOCD) scanning backwards from end (up to 64KB comment).
	let eocdOffset = -1;
	const minOffset = Math.max(0, bytes.byteLength - 65_557);
	for (let i = bytes.byteLength - 22; i >= minOffset; i--) {
		if (view.getUint32(i, true) === EOCD_SIG) {
			eocdOffset = i;
			break;
		}
	}
	if (eocdOffset === -1) {
		throw new Error('Invalid ZIP archive: End of Central Directory not found.');
	}

	const entryCount = view.getUint16(eocdOffset + 10, true);
	const cdOffset = view.getUint32(eocdOffset + 16, true);

	if (entryCount > maxFiles * 4) {
		throw new Error(`ZIP archive has too many entries (${entryCount}).`);
	}

	const entries: ZipEntry[] = [];
	let offset = cdOffset;
	let totalBytes = 0;

	for (let i = 0; i < entryCount && offset + 46 <= bytes.byteLength; i++) {
		if (view.getUint32(offset, true) !== CD_SIG) break;
		const method = view.getUint16(offset + 10, true);
		const compressedSize = view.getUint32(offset + 20, true);
		const uncompressedSize = view.getUint32(offset + 24, true);
		const nameLen = view.getUint16(offset + 28, true);
		const extraLen = view.getUint16(offset + 30, true);
		const commentLen = view.getUint16(offset + 32, true);
		const localHeaderOffset = view.getUint32(offset + 42, true);

		const rawName = new TextDecoder().decode(bytes.subarray(offset + 46, offset + 46 + nameLen));
		offset += 46 + nameLen + extraLen + commentLen;

		const safePath = sanitizeZipPath(rawName);
		if (!safePath) continue;
		if (entries.length >= maxFiles) break;
		if (uncompressedSize > maxFileBytes) continue;
		if (totalBytes + uncompressedSize > maxTotalBytes) {
			throw new Error(`ZIP archive exceeds maximum uncompressed size (${maxTotalBytes} bytes).`);
		}

		if (localHeaderOffset + 30 > bytes.byteLength || view.getUint32(localHeaderOffset, true) !== LFH_SIG) {
			continue;
		}
		const lfhNameLen = view.getUint16(localHeaderOffset + 26, true);
		const lfhExtraLen = view.getUint16(localHeaderOffset + 28, true);
		const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
		const dataEnd = dataStart + compressedSize;
		if (dataEnd > bytes.byteLength) continue;

		const slice = bytes.subarray(dataStart, dataEnd);
		let data: Uint8Array;
		if (method === 0) {
			data = slice;
		} else if (method === 8) {
			data = new Uint8Array(inflateRawSync(slice, { maxOutputLength: maxFileBytes }));
		} else {
			continue;
		}

		totalBytes += data.byteLength;
		if (totalBytes > maxTotalBytes) {
			throw new Error(`ZIP archive exceeds maximum uncompressed size (${maxTotalBytes} bytes).`);
		}
		entries.push({ path: safePath, data });
	}

	// If every entry sits inside one common top-level wrapper folder (e.g. "my-app-main/src/..."), strip it.
	if (entries.length > 0) {
		const firstSeg = entries[0].path.split('/')[0];
		if (firstSeg && entries.every((e) => e.path.startsWith(`${firstSeg}/`))) {
			return entries.map((e) => ({ path: e.path.slice(firstSeg.length + 1), data: e.data }));
		}
	}
	return entries;
}
