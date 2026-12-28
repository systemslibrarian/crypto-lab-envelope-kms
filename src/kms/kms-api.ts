import { aesKwUnwrap, aesKwWrap } from '../crypto/aes-kw';
import { aeadOpen, aeadSeal } from '../crypto/aead';
import { zeroize } from '../crypto/bytes';
import { auditLog, type AuditSink } from './audit-log';
import { kekStore, type KekStore } from './kek-store';

export type WrappedDekRef = {
  wrappedDEK: Uint8Array;
  kekId: string;
  kekVersion: number;
};

export type DataKeyResponse = WrappedDekRef & { plaintextDEK: Uint8Array };

export type EncryptResponse = WrappedDekRef & {
  ciphertext: Uint8Array;
  iv: Uint8Array;
  tag: Uint8Array;
  aad: Uint8Array;
};

export class KmsApi {
  /** The page uses the shared store and log. The Challenge gives each game a store of its own. */
  constructor(
    private readonly store: KekStore = kekStore,
    private readonly log: AuditSink = auditLog,
  ) {}

  async CreateKey(spec = 'AES256', principal = 'app'): Promise<{ keyId: string; version: number }> {
    try {
      const created = this.store.createKey(spec);
      this.log.append({
        operation: 'CreateKey',
        principal,
        keyId: created.keyId,
        kekVersion: created.version,
        success: true,
      });
      return created;
    } catch (error) {
      this.log.append({
        operation: 'CreateKey',
        principal,
        success: false,
        details: String(error),
      });
      throw error;
    }
  }

  async GenerateDataKey(
    keyId: string,
    keyLength = 32,
    principal = 'app',
  ): Promise<DataKeyResponse> {
    try {
      if (keyLength !== 32) throw new Error('This demo supports 256-bit DEKs only');
      const plaintextDEK = crypto.getRandomValues(new Uint8Array(keyLength));
      const { material, version } = this.store.getMaterialForWrap(keyId);
      const wrappedDEK = aesKwWrap(material, plaintextDEK);
      this.log.append({
        operation: 'GenerateDataKey',
        principal,
        keyId,
        kekVersion: version,
        success: true,
        details: `plaintextDEK=${keyLength} bytes, wrappedDEK=${wrappedDEK.length} bytes`,
      });
      return { plaintextDEK, wrappedDEK, kekId: keyId, kekVersion: version };
    } catch (error) {
      this.log.append({
        operation: 'GenerateDataKey',
        principal,
        keyId,
        success: false,
        details: String(error),
      });
      throw error;
    }
  }

  async Encrypt(
    input: { plaintext: Uint8Array; keyId: string; aad?: Uint8Array },
    principal = 'app',
  ): Promise<EncryptResponse> {
    let plaintextDEK: Uint8Array | undefined;
    try {
      const aad = input.aad ?? new Uint8Array();
      const dataKey = await this.GenerateDataKey(input.keyId, 32, principal);
      plaintextDEK = dataKey.plaintextDEK;
      const { ciphertext, iv, tag } = await aeadSeal(input.plaintext, plaintextDEK, aad);
      this.log.append({
        operation: 'Seal',
        principal,
        keyId: input.keyId,
        kekVersion: dataKey.kekVersion,
        success: true,
        details: `kms Encrypt ciphertext=${ciphertext.length}`,
      });
      return {
        ciphertext,
        iv,
        tag,
        aad,
        wrappedDEK: dataKey.wrappedDEK,
        kekId: dataKey.kekId,
        kekVersion: dataKey.kekVersion,
      };
    } catch (error) {
      this.log.append({
        operation: 'Seal',
        principal,
        keyId: input.keyId,
        success: false,
        details: String(error),
      });
      throw error;
    } finally {
      if (plaintextDEK) zeroize(plaintextDEK);
    }
  }

  async Decrypt(input: WrappedDekRef, principal = 'app'): Promise<Uint8Array> {
    try {
      const material = this.store.getMaterialForUnwrap(input.kekId, input.kekVersion);
      const plaintextDEK = aesKwUnwrap(material, input.wrappedDEK);
      this.log.append({
        operation: 'Decrypt',
        principal,
        keyId: input.kekId,
        kekVersion: input.kekVersion,
        success: true,
        details: `returned DEK bytes=${plaintextDEK.length}`,
      });
      return plaintextDEK;
    } catch (error) {
      this.log.append({
        operation: 'Decrypt',
        principal,
        keyId: input.kekId,
        kekVersion: input.kekVersion,
        success: false,
        details: String(error),
      });
      throw error;
    }
  }

  async DecryptEnvelope(
    input: WrappedDekRef & {
      ciphertext: Uint8Array;
      iv: Uint8Array;
      tag: Uint8Array;
      aad?: Uint8Array;
    },
    principal = 'app',
  ): Promise<Uint8Array> {
    const dek = await this.Decrypt(input, principal);
    try {
      const plaintext = await aeadOpen(
        input.ciphertext,
        input.iv,
        input.tag,
        dek,
        input.aad ?? new Uint8Array(),
      );
      return plaintext;
    } finally {
      dek.fill(0);
    }
  }

  async ReEncrypt(
    input: {
      wrappedDEK: Uint8Array;
      sourceKek: WrappedDekRef;
      destKek: { keyId: string; version?: number };
    },
    principal = 'app',
  ): Promise<WrappedDekRef> {
    let plaintextDEK: Uint8Array | undefined;
    try {
      const sourceMaterial = this.store.getMaterialForUnwrap(
        input.sourceKek.kekId,
        input.sourceKek.kekVersion,
      );
      plaintextDEK = aesKwUnwrap(sourceMaterial, input.wrappedDEK);
      const { material: destMaterial, version: destVersion } = this.store.getMaterialForWrap(
        input.destKek.keyId,
      );
      if (input.destKek.version !== undefined && input.destKek.version !== destVersion) {
        throw new Error('ReEncrypt requires an active destination KEK version');
      }
      const wrappedDEK = aesKwWrap(destMaterial, plaintextDEK);
      this.log.append({
        operation: 'ReEncrypt',
        principal,
        keyId: input.destKek.keyId,
        kekVersion: destVersion,
        success: true,
        details: `${input.sourceKek.kekId}@v${input.sourceKek.kekVersion} -> ${input.destKek.keyId}@v${destVersion}`,
      });
      return { wrappedDEK, kekId: input.destKek.keyId, kekVersion: destVersion };
    } catch (error) {
      this.log.append({
        operation: 'ReEncrypt',
        principal,
        success: false,
        details: String(error),
      });
      throw error;
    } finally {
      if (plaintextDEK) zeroize(plaintextDEK);
    }
  }

  async ScheduleKeyDeletion(keyId: string, windowDays: number, principal = 'app'): Promise<void> {
    try {
      this.store.scheduleDeletion(keyId, windowDays);
      this.log.append({
        operation: 'ScheduleKeyDeletion',
        principal,
        keyId,
        success: true,
        details: `${windowDays} days`,
      });
    } catch (error) {
      this.log.append({
        operation: 'ScheduleKeyDeletion',
        principal,
        keyId,
        success: false,
        details: String(error),
      });
      throw error;
    }
  }

  async RotateKey(keyId: string, principal = 'app'): Promise<{ keyId: string; version: number }> {
    try {
      const rotated = this.store.rotateKey(keyId);
      this.log.append({
        operation: 'RotateKey',
        principal,
        keyId,
        kekVersion: rotated.version,
        success: true,
      });
      return rotated;
    } catch (error) {
      this.log.append({
        operation: 'RotateKey',
        principal,
        keyId,
        success: false,
        details: String(error),
      });
      throw error;
    }
  }
}

export const kmsApi = new KmsApi();
