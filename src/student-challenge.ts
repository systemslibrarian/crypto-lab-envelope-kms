import starter from '../python/starters/whose_dek.py?raw';
import solution from '../python/solutions/whose_dek.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhoseDekGame } from './challenge/whose-dek';

export function mountEnvelopeKmsChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'envelope-kms',
    level: 'Intermediate',
    goal: 'Predict whose data keys an attacker gets after stealing one KEK and taking over one caller of the KMS.',
    intro:
      'The two exercises above ask two questions: who may use a key, and what does a stolen key still open? In a real system both questions come together. Here eight tenants share four KEKs in a new way in every game, and each KEK has its own rule for callers. You write the rule that says whose DEKs are exposed, and then the lab runs the attack with real key wrapping and real decryption.',
    rules:
      'Every game has 8 new records and 4 new KEKs. At least 3 DEKs are exposed and at least 3 are safe. There are 182 possible lists of answers and all are equally likely, so guessing wins about 1 game in 182. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'whose-dek',
      label: 'Whose DEK is exposed?',
      description:
        'Eight tenants keep one record each. Each record has its own DEK, and each DEK is wrapped under one version of one of four KEKs. The attacker has a copy of the whole storage, the raw bytes of one KEK version, and the account of one caller of the KMS. Your program must decide for each tenant whether the attacker gets the DEK.',
      inputHint:
        'Return a list of 8 answers, in the order of the records: True if the attacker gets the tenant’s DEK, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary. "records" has one entry for each tenant, with "tenant", "kek" and "version". "keks" has one entry for each KEK, with "kek", "active_version", "policy" ("log_only" or "grant_check") and "grants", a list of callers. "stolen_key" has the "kek" and the "version" that the attacker holds. "caller" is the name under which the attacker can call the KMS.',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all your predictions were right. The result is about the attacker of this game, who has one stolen key version, one caller and a copy of the storage. It says nothing about how likely such a theft is, or about how a real cloud KMS checks its callers.',
      card: {
        construction:
          'Each DEK is wrapped with AES Key Wrap (RFC 3394) and seals one record with AES-256-GCM. A KEK that was rotated has two versions. New DEKs are wrapped under the newest version, and the KMS keeps the old version, so that older records can still be opened.',
        game: 'The attacker tries two ways on every record. It tries the stolen key directly on the wrapped DEK. It also asks the KMS to unwrap the DEK, under the name of the caller. A KEK with the policy "log_only" unwraps for every caller and only writes down the name. A KEK with the policy "grant_check" unwraps only for callers in its list of grants.',
        budget:
          'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'A program says that a DEK is safe whenever its KEK has "grant_check" and no grant for the attacker’s caller. Before you run anything, decide which tenants this program gets wrong, and why.',
        notes: [
          'In this game the KMS knows for sure who is calling. In the exercise above, the names are only text that anybody can type.',
          'The grants of a "log_only" KEK are written down too, but nobody checks them.',
          'The attacker gets a DEK if at least one of the two ways works.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC3394', label: 'RFC 3394' },
          { href: 'https://doi.org/10.6028/NIST.SP.800-57pt1r5', label: 'NIST SP 800-57 Part 1' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Two ways to a DEK.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program asks two separate questions for each tenant. Does the stolen key fit? It fits when the KEK and the version are the same, and then no policy can help, because the attacker does not ask the KMS. Does the KMS help? It does when the KEK only logs its callers, or when the caller has a grant. The version does not matter here, because the KMS still opens old versions. A DEK is exposed when at least one answer is yes. Separate KEKs limit the damage of a stolen key, and a grant check limits the damage of a stolen account. One of them does not replace the other. A program that trusts the grant check against a stolen key is wrong in every game here.',
      createGame: () => createWhoseDekGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, False, True, False, False, True, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one scenario and mark the records that the stolen key opens.',
        'In the same scenario, mark the records that the KMS opens for the attacker’s caller. Write down your eight answers.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that it compares only the KEK and not the version. Find a tenant that it gets wrong and explain it.',
        'Suppose that every tenant had a KEK of its own. Say which exposures would disappear and which would stay.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
