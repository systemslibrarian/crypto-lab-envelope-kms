/**
 * Challenge game: whose data keys (DEKs) does an attacker get?
 *
 * Eight tenants share four KEKs. The attacker holds one stolen KEK version and can call the KMS
 * under one name. The student predicts for each tenant whether the DEK is exposed. Then the lab
 * wraps and seals everything with its own KMS code and lets the attacker try both ways.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { aeadOpen, aeadSeal } from '../crypto/aead';
import { aesKwUnwrap, aesKwWrap } from '../crypto/aes-kw';
import { encoder } from '../crypto/bytes';
import { AccessDeniedError, decryptWithGrants } from '../kms/access-policy';
import { KekStore } from '../kms/kek-store';
import { KmsApi, type WrappedDekRef } from '../kms/kms-api';
import {
  createScenarioGame,
  drawAnswers,
  pick,
  randomBelow,
  shuffled,
  yesOrNo,
  type Outcome,
} from './scenario-game';

const TENANTS = ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'] as const;
const KEKS = ['K1', 'K2', 'K3', 'K4'] as const;
const CALLERS = ['alice', 'bob', 'carol', 'dave'] as const;
/** At least this many DEKs are exposed, and at least this many are not. */
const LEAST = 3;

export type StoredRecord = { tenant: string; kek: string; version: number };
export type KekFacts = {
  kek: string;
  active_version: number;
  policy: 'log_only' | 'grant_check';
  grants: string[];
};
export type Scene = {
  records: StoredRecord[];
  keks: KekFacts[];
  stolen_key: { kek: string; version: number };
  caller: string;
};

export const rules = yesOrNo({
  exercise: 'whose-dek',
  noun: 'tenant',
  shape: "True if the attacker gets the tenant's DEK, False if not.",
  yes: 'that the attacker gets this DEK',
  no: 'that the attacker does not get this DEK',
});

export type Reading = { right: boolean; careless: Record<string, boolean> };

/** Decide every tenant on paper: the right answer, and those of five careless readers. */
export function readScene({ records, keks, stolen_key, caller }: Scene): Reading[] {
  return records.map(({ kek: name, version }) => {
    const kek = keks.find((one) => one.kek === name)!;
    const sameKek = name === stolen_key.kek;
    const byKey = sameKek && version === stolen_key.version;
    const logOnly = kek.policy === 'log_only';
    const granted = kek.grants.includes(caller);
    return {
      right: byKey || logOnly || granted,
      careless: {
        thePolicyStopsAStolenKey: logOnly || granted,
        onlyGrantsMatter: byKey || granted,
        aGrantCheckStopsEverybody: byKey || logOnly,
        aStolenKeyOpensAllVersions: sameKek || logOnly || granted,
        theKmsOpensOnlyTheNewest: byKey || ((logOnly || granted) && version === kek.active_version),
      },
    };
  });
}

/* ---------- Drawing a scenario ---------- */

/** The stolen KEK, one that only logs, one with a grant for the caller, and any other, in random order. */
function drawCandidate(): Scene {
  const caller = pick(CALLERS);
  const others = CALLERS.filter((name) => name !== caller);
  const names = shuffled(KEKS);
  const [stolen, logging, granting, free] = names;
  const make = (
    kek: string,
    policy: KekFacts['policy'],
    withCaller: boolean,
    newest = 1 + randomBelow(2),
  ): KekFacts => ({
    kek,
    active_version: newest,
    policy,
    grants: [
      ...(withCaller ? [caller] : []),
      ...shuffled(others).slice(0, 1 + randomBelow(2) - (withCaller ? 1 : 0)),
    ].sort(),
  });
  const keks = [
    make(stolen, 'grant_check', false, 2),
    make(logging, 'log_only', false),
    make(granting, 'grant_check', true),
    make(free, pick(['log_only', 'grant_check'] as const), randomBelow(2) === 1),
  ].sort((a, b) => (a.kek < b.kek ? -1 : 1));
  const version = 1 + randomBelow(2);
  const places = [
    { kek: stolen, version },
    { kek: stolen, version: 3 - version },
    ...[logging, granting, pick(names), pick(names), pick(names), pick(names)].map((kek) => ({
      kek,
      version: 1 + randomBelow(keks.find((one) => one.kek === kek)!.active_version),
    })),
  ];
  const records = shuffled(places).map((place, index) => ({ tenant: TENANTS[index], ...place }));
  return { records, keks, stolen_key: { kek: stolen, version }, caller };
}

/** Draw the answers first, then a scenario that has them and that catches all careless readers. */
export function drawScene(): Scene {
  const answers = drawAnswers(TENANTS.length, LEAST);
  for (;;) {
    const scene = drawCandidate();
    const readings = readScene(scene);
    const exposed = scene.records.filter((_, index) => readings[index].right);
    if (exposed.length !== answers.filter(Boolean).length) continue;
    const caught = Object.keys(readings[0].careless).every((reader) =>
      readings.some((one) => one.careless[reader] !== one.right),
    );
    if (!caught) continue;
    // Give the tenant letters out again, so that every answer stands where it was drawn.
    const safe = scene.records.filter((_, index) => !readings[index].right);
    const [yes, no] = [shuffled(exposed), shuffled(safe)];
    const records = TENANTS.map((tenant, index) => ({
      ...(answers[index] ? yes : no).pop()!,
      tenant,
    }));
    return { ...scene, records };
  }
}

/* ---------- The attack ---------- */

/** Only a failed integrity check counts as "the key does not fit". */
function unwrapWith(key: Uint8Array, wrapped: Uint8Array): Uint8Array | null {
  try {
    return aesKwUnwrap(key, wrapped);
  } catch {
    return null;
  }
}

/** Seal one record for every tenant, then let the attacker use the stolen key and the caller. */
export async function runAttack({
  records,
  keks,
  stolen_key,
  caller,
}: Scene): Promise<Outcome<boolean>[]> {
  // The game has a store of its own and keeps no log, so the exhibits of the page stay as they are.
  const store = new KekStore();
  const log = { append: () => undefined };
  const api = new KmsApi(store, log);
  const ids = new Map(keks.map(({ kek }) => [kek, store.createKey().keyId]));
  const sealed = new Map<
    string,
    { ref: WrappedDekRef; payload: Awaited<ReturnType<typeof aeadSeal>>; aad: Uint8Array }
  >();
  for (const version of [1, 2]) {
    for (const { kek, active_version } of keks)
      if (version === 2 && active_version === 2) store.rotateKey(ids.get(kek)!);
    for (const record of records.filter((one) => one.version === version)) {
      const kekId = ids.get(record.kek)!;
      const { material, version: kekVersion } = store.getMaterialForWrap(kekId);
      const dek = crypto.getRandomValues(new Uint8Array(32));
      const aad = encoder.encode(`tenant=${record.tenant}`);
      sealed.set(record.tenant, {
        ref: { wrappedDEK: aesKwWrap(material, dek), kekId, kekVersion },
        payload: await aeadSeal(
          encoder.encode(`fictional record of tenant ${record.tenant}`),
          dek,
          aad,
        ),
        aad,
      });
    }
  }
  const stolen = store.getMaterialForUnwrap(ids.get(stolen_key.kek)!, stolen_key.version);

  return Promise.all(
    records.map(async ({ tenant, kek, version }) => {
      const { ref, payload, aad } = sealed.get(tenant)!;
      const { policy, grants } = keks.find((one) => one.kek === kek)!;
      const byKey = unwrapWith(stolen, ref.wrappedDEK);
      const byKms = await askTheKms(ref, policy, grants);
      let answer = false;
      for (const dek of [byKey, byKms]) {
        if (dek) answer = (await opens(dek, payload, aad)) || answer;
      }
      let why = `The stolen key did not unwrap the DEK of tenant ${tenant}, which is under ${kek}, and ${kek} refused ${caller}, who has no grant.`;
      if (byKey)
        why = `The DEK of tenant ${tenant} is wrapped under ${kek} version ${version}. That is the stolen key, so the attacker unwrapped it without asking the KMS.`;
      else if (byKms && grants.includes(caller))
        why = `${kek} has a grant for ${caller}, so the KMS unwrapped the DEK of tenant ${tenant} for the attacker.`;
      else if (byKms)
        why = `${kek} only logs its callers, so the KMS unwrapped the DEK of tenant ${tenant} for ${caller}, who has no grant.`;
      else if (kek === stolen_key.kek)
        why = `The DEK of tenant ${tenant} is wrapped under ${kek} version ${version}. The stolen key is version ${stolen_key.version}, so it did not unwrap this DEK, and ${kek} refused ${caller}.`;
      return {
        answer,
        why,
        evidence: { by_stolen_key: byKey !== null, by_kms_call: byKms !== null },
      };
    }),
  );

  async function askTheKms(
    ref: WrappedDekRef,
    policy: KekFacts['policy'],
    grants: string[],
  ): Promise<Uint8Array | null> {
    if (policy === 'log_only') return api.Decrypt(ref, caller);
    const allowed = grants.map((principal) => ({
      principal,
      keyId: ref.kekId,
      operation: 'Decrypt' as const,
    }));
    try {
      return await decryptWithGrants(ref, caller, allowed, api, log);
    } catch (error) {
      if (error instanceof AccessDeniedError) return null;
      throw error;
    }
  }
}

/** A DEK counts only when it really opens the record. */
async function opens(
  dek: Uint8Array,
  { ciphertext, iv, tag }: Awaited<ReturnType<typeof aeadSeal>>,
  aad: Uint8Array,
): Promise<boolean> {
  try {
    await aeadOpen(ciphertext, iv, tag, dek, aad);
    return true;
  } catch {
    return false;
  }
}

/** One fresh game for the browser Challenge. */
export function createWhoseDekGame(scene: Scene = drawScene()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: structuredClone(scene),
    names: scene.records.map((one) => `tenant ${one.tenant}`),
    run: () => runAttack(scene),
  });
}
