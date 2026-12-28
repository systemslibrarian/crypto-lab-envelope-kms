/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/whose-dek.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = 'reproduces every scenario that was worked out by hand, with real key wrapping';

export const mutations = [
  // The win and lose check.
  {
    name: 'a game with a wrong prediction is won',
    owner: 'is won only when every prediction is right',
    file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1',
  },
  {
    name: 'a wrong prediction counts as right',
    owner: 'is won only when every prediction is right',
    file: frame,
    before: 'prediction === answer,',
    after: 'prediction !== answer,',
  },
  // The lab's own outcome.
  {
    name: 'the attacker cannot call the KMS',
    owner: byHand,
    before: 'for (const dek of [byKey, byKms]) {',
    after: 'for (const dek of [byKey]) {',
  },
  {
    name: 'a grant check lets every caller in',
    owner: byHand,
    before: 'const allowed = grants.map(',
    after: 'const allowed = [...grants, caller].map(',
  },
  {
    name: 'the stolen key is always the newest version',
    owner: byHand,
    before: 'ids.get(stolen_key.kek)!, stolen_key.version)',
    after: 'ids.get(stolen_key.kek)!, store.getCurrentVersion(ids.get(stolen_key.kek)!))',
  },
];
