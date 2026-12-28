import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, encoder } from '../crypto/bytes';

const STORAGE_KEY = 'audit-log-v1';

function safeStorage(): Storage | null {
  try {
    return typeof globalThis !== 'undefined' && 'localStorage' in globalThis
      ? ((globalThis as { localStorage?: Storage }).localStorage ?? null)
      : null;
  } catch {
    return null;
  }
}

function safeRead(key: string): string | null {
  try {
    return safeStorage()?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

function safeWrite(key: string, value: string): void {
  try {
    safeStorage()?.setItem(key, value);
  } catch {
    /* ignore quota / unavailable */
  }
}

function safeRemove(key: string): void {
  try {
    safeStorage()?.removeItem(key);
  } catch {
    /* ignore */
  }
}

export type AuditOperation =
  | 'CreateKey'
  | 'GenerateDataKey'
  | 'Decrypt'
  | 'ReEncrypt'
  | 'RotateKey'
  | 'ScheduleKeyDeletion'
  | 'Seal'
  | 'Open'
  | 'RewrapEnvelope';

export type AuditEntry = {
  index: number;
  timestamp: string;
  operation: AuditOperation;
  principal: string;
  keyId?: string;
  kekVersion?: number;
  success: boolean;
  prev_hash: string;
  details?: string;
  hash: string;
};

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v)).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(',')}}`;
}

function hashEntry(payload: Omit<AuditEntry, 'hash'>): string {
  return bytesToHex(sha256(encoder.encode(canonicalize(payload))));
}

/** What the KMS needs of a log: somewhere to put its entries. */
export type AuditSink = { append(entry: Parameters<AuditLog['append']>[0]): unknown };

export class AuditLog {
  private entries: AuditEntry[] = [];

  constructor() {
    this.entries = this.load();
  }

  append(entry: Omit<AuditEntry, 'index' | 'timestamp' | 'prev_hash' | 'hash'>): AuditEntry {
    const index = this.entries.length;
    const prev_hash = index === 0 ? 'GENESIS' : this.entries[index - 1].hash;
    const timestamp = new Date().toISOString();
    const payload = { index, timestamp, prev_hash, ...entry };
    const hash = hashEntry(payload);
    const out: AuditEntry = { ...payload, hash };
    this.entries.push(out);
    this.persist();
    return out;
  }

  list(): AuditEntry[] {
    return this.entries.map((e) => ({ ...e }));
  }

  tamper(index: number, details: string): void {
    const target = this.entries[index];
    if (!target) throw new Error('Invalid audit index');
    target.details = details;
    this.persist();
  }

  clear(): void {
    this.entries = [];
    safeRemove(STORAGE_KEY);
  }

  verify(): { ok: boolean; brokenIndex: number | null } {
    const detail = this.verifyDetail();
    return { ok: detail.ok, brokenIndex: detail.brokenIndex };
  }

  /**
   * Like verify(), but also returns WHY the chain broke — whether the entry's own
   * hash no longer matches its content, or its prev_hash no longer matches the
   * previous entry's hash — plus the recomputed hash so the UI can show exactly
   * which bytes stopped matching. This makes direct-edit detection visible; an
   * unkeyed chain alone is not an append-only guarantee against full rewrites.
   */
  verifyDetail(): {
    ok: boolean;
    brokenIndex: number | null;
    reason: 'content-hash' | 'prev-link' | null;
    storedHash: string | null;
    recomputedHash: string | null;
    expectedPrev: string | null;
  } {
    for (let i = 0; i < this.entries.length; i += 1) {
      const entry = this.entries[i];
      const expectedPrev = i === 0 ? 'GENESIS' : this.entries[i - 1].hash;
      if (entry.prev_hash !== expectedPrev) {
        return {
          ok: false,
          brokenIndex: i,
          reason: 'prev-link',
          storedHash: entry.hash,
          recomputedHash: entry.hash,
          expectedPrev,
        };
      }
      const { hash: _hash, ...payload } = entry;
      const recomputed = hashEntry(payload);
      if (recomputed !== entry.hash) {
        return {
          ok: false,
          brokenIndex: i,
          reason: 'content-hash',
          storedHash: entry.hash,
          recomputedHash: recomputed,
          expectedPrev,
        };
      }
    }
    return {
      ok: true,
      brokenIndex: null,
      reason: null,
      storedHash: null,
      recomputedHash: null,
      expectedPrev: null,
    };
  }

  private persist(): void {
    safeWrite(STORAGE_KEY, JSON.stringify(this.entries));
  }

  private load(): AuditEntry[] {
    const raw = safeRead(STORAGE_KEY);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as AuditEntry[];
      if (!Array.isArray(parsed)) return [];
      return parsed;
    } catch {
      return [];
    }
  }
}

export const auditLog = new AuditLog();
