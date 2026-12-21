export interface ZipEntrySummary {
  name: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  previewText: string | null;
}

export interface ZipArchiveSummary {
  valid: boolean;
  entryCount: number;
  totalUncompressedBytes: number;
  entries: ZipEntrySummary[];
  error?: string;
}

const EOCD_SIG = 0x06054b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;
const MAX_ENTRIES_DISPLAY = 200;
const MAX_PREVIEW_BYTES = 8192;

function isTextPreviewable(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower.endsWith('.trace') ||
    lower.endsWith('.network') ||
    lower.endsWith('.json') ||
    lower.endsWith('.txt') ||
    lower.endsWith('.log')
  );
}

async function tryInflateRaw(bytes: Uint8Array): Promise<string | null> {
  if (typeof DecompressionStream === 'undefined') {
    return null;
  }
  try {
    const ds = new DecompressionStream('deflate-raw');
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const stream = new Blob([copy.buffer]).stream().pipeThrough(ds);
    const reader = stream.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (total < MAX_PREVIEW_BYTES) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
    await reader.cancel().catch(() => {});
    const merged = new Uint8Array(Math.min(total, MAX_PREVIEW_BYTES));
    let offset = 0;
    for (const ch of chunks) {
      const take = Math.min(ch.byteLength, merged.byteLength - offset);
      merged.set(ch.subarray(0, take), offset);
      offset += take;
      if (offset >= merged.byteLength) break;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(merged);
  } catch {
    return null;
  }
}

/**
 * Inspects a downloaded Playwright trace.zip archive in-memory via the ZIP central directory
 * without requiring any backend trace unpacking endpoint.
 */
export async function inspectZipArchive(buffer: ArrayBuffer): Promise<ZipArchiveSummary> {
  const bytes = new Uint8Array(buffer);
  if (bytes.byteLength < 22) {
    return { valid: false, entryCount: 0, totalUncompressedBytes: 0, entries: [], error: 'File too small to be a valid ZIP archive.' };
  }

  const view = new DataView(buffer);
  const searchStart = Math.max(0, bytes.byteLength - 65557);
  let eocdOffset = -1;
  for (let i = bytes.byteLength - 22; i >= searchStart; i--) {
    if (view.getUint32(i, true) === EOCD_SIG) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    return { valid: false, entryCount: 0, totalUncompressedBytes: 0, entries: [], error: 'ZIP End-of-Central-Directory header not found.' };
  }

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  if (cdOffset >= bytes.byteLength) {
    return { valid: false, entryCount: 0, totalUncompressedBytes: 0, entries: [], error: 'Invalid ZIP central directory offset.' };
  }

  const entries: ZipEntrySummary[] = [];
  let cursor = cdOffset;
  let totalUncompressedBytes = 0;
  let previewedCount = 0;
  const decoder = new TextDecoder('utf-8', { fatal: false });

  for (let i = 0; i < totalEntries && cursor + 46 <= bytes.byteLength; i++) {
    if (view.getUint32(cursor, true) !== CD_SIG) {
      break;
    }
    const method = view.getUint16(cursor + 10, true);
    const compSize = view.getUint32(cursor + 20, true);
    const uncompSize = view.getUint32(cursor + 24, true);
    const nameLen = view.getUint16(cursor + 28, true);
    const extraLen = view.getUint16(cursor + 30, true);
    const commentLen = view.getUint16(cursor + 32, true);
    const localHeaderOffset = view.getUint32(cursor + 42, true);

    if (cursor + 46 + nameLen > bytes.byteLength) {
      break;
    }
    const name = decoder.decode(bytes.subarray(cursor + 46, cursor + 46 + nameLen));
    totalUncompressedBytes += uncompSize;

    let previewText: string | null = null;
    if (
      entries.length < MAX_ENTRIES_DISPLAY &&
      previewedCount < 3 &&
      isTextPreviewable(name) &&
      localHeaderOffset + 30 <= bytes.byteLength &&
      view.getUint32(localHeaderOffset, true) === LFH_SIG
    ) {
      const lfhNameLen = view.getUint16(localHeaderOffset + 26, true);
      const lfhExtraLen = view.getUint16(localHeaderOffset + 28, true);
      const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
      const dataEnd = Math.min(bytes.byteLength, dataStart + compSize);
      if (dataStart < dataEnd) {
        const rawData = bytes.subarray(dataStart, dataEnd);
        if (method === 0) {
          previewText = decoder.decode(rawData.subarray(0, MAX_PREVIEW_BYTES));
          previewedCount++;
        } else if (method === 8) {
          previewText = await tryInflateRaw(rawData);
          if (previewText !== null) previewedCount++;
        }
      }
    }

    if (entries.length < MAX_ENTRIES_DISPLAY) {
      entries.push({
        name,
        compressionMethod: method,
        compressedSize: compSize,
        uncompressedSize: uncompSize,
        previewText,
      });
    }
    cursor += 46 + nameLen + extraLen + commentLen;
  }

  return {
    valid: true,
    entryCount: totalEntries,
    totalUncompressedBytes,
    entries,
  };
}
