import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/scenarios.json';
import { auditLog } from '../kms/audit-log';
import { kekStore } from '../kms/kek-store';
import { createWhoseDekGame, drawScene, readScene, runAttack, type Scene } from './whose-dek';

/** Scenarios with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as { why: string; info: Scene; exposed: boolean[] }[];

/** A student's program, written again here from the rules of the game. */
const judge = (
  { records, keks, stolen_key, caller }: Scene,
  countsTheStolenKey = true,
): boolean[] =>
  records.map(({ kek, version }) => {
    if (countsTheStolenKey && kek === stolen_key.kek && version === stolen_key.version) return true;
    const { policy, grants } = keks.find((one) => one.kek === kek)!;
    return policy === 'log_only' ? true : grants.includes(caller);
  });

describe('Whose DEK Challenge', () => {
  it('reproduces every scenario that was worked out by hand, with real key wrapping', async () => {
    expect(byHand).toHaveLength(6);
    for (const { why, info, exposed } of byHand) {
      expect(
        (await runAttack(info)).map((one) => one.answer),
        why,
      ).toEqual(exposed);
      expect(
        readScene(info).map((one) => one.right),
        why,
      ).toEqual(exposed);
    }
  });

  it('gives the program the scenario and nothing about the outcome, and leaves the exhibits alone', async () => {
    const { info } = byHand[5];
    const before = JSON.stringify([auditLog.list(), kekStore.exportMetadata()]);
    const game = createWhoseDekGame(info);
    expect(await game.oracles.info(null)).toEqual(info);
    await game.finish(game.parseResult(judge(info)));
    expect(JSON.stringify([auditLog.list(), kekStore.exportMetadata()])).toBe(before);
  });

  it('is won in fresh games by asking both questions, and never by trusting the policy alone', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const scene = drawScene();
      const game = createWhoseDekGame(scene);
      const info = (await game.oracles.info(null)) as unknown as Scene;
      expect(await game.finish(game.parseResult(judge(info)))).toMatchObject({
        won: true,
        title: 'All 8 predictions are right',
      });
      const careless = createWhoseDekGame(scene);
      const lost = await careless.finish(careless.parseResult(judge(info, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(
        /^Your program predicted that the attacker does not get this DEK\. The DEK of tenant [A-H] is wrapped under K\d version \d\. That is the stolen key/,
      );
    }
  });

  it('draws the 182 lists of answers, and all five careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const readings = readScene(drawScene());
      const right = readings.map((one) => one.right);
      const exposed = right.filter(Boolean).length;
      expect(exposed >= 3 && exposed <= 5).toBe(true);
      for (const reader of Object.keys(readings[0].careless))
        expect(
          readings.map((one) => one.careless[reader]),
          reader,
        ).not.toEqual(right);
      lists.add(right.join());
    }
    // Each list is missing after 1,500 draws with a chance of about 1 in 3,800, so a list or two may
    // be missing by chance. More than three missing lists happen less than once in a million runs.
    expect(lists.size).toBeGreaterThanOrEqual(179);
  }, 30_000);

  it('says which of the two ways worked, or why both failed', async () => {
    const whys = (await runAttack(byHand[5].info)).map((one) => one.why);
    expect(whys[0]).toBe(
      'The DEK of tenant A is wrapped under K1 version 2. That is the stolen key, so the attacker unwrapped it without asking the KMS.',
    );
    expect(whys[1]).toBe(
      'The DEK of tenant B is wrapped under K1 version 1. The stolen key is version 2, so it did not unwrap this DEK, and K1 refused carol.',
    );
    expect(whys[2]).toBe(
      'K2 only logs its callers, so the KMS unwrapped the DEK of tenant C for carol, who has no grant.',
    );
    expect(whys[4]).toBe(
      'The stolen key did not unwrap the DEK of tenant E, which is under K4, and K4 refused carol, who has no grant.',
    );
    expect(whys[5]).toBe(
      'K3 has a grant for carol, so the KMS unwrapped the DEK of tenant F for the attacker.',
    );
  });
});
