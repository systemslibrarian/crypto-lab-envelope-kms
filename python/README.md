# Envelope KMS Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-envelope-kms/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/whose_dek.py` and read it. It prints the keys and the tenants.
2. Run it. It says that no DEK is exposed, so it wins no games yet.

   ```sh
   python3 run_game.py starters/whose_dek.py
   ```

3. Decide for each tenant whether the attacker gets the DEK.

On Windows, type `py` instead of `python3`.

## The exercise

Eight tenants keep one record each. Every record has its own data key, the DEK. Every DEK is wrapped
under one of four key-encryption keys, the KEKs. An attacker has a copy of the whole storage, one
stolen version of one KEK, and the account of one caller of the KMS. Whose DEKs does the attacker get?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `records` | a list with one entry for each tenant: `tenant`, `kek` and `version`, the KEK version that wraps the DEK |
| `keks` | a list with one entry for each KEK, see below |
| `stolen_key` | the KEK version that the attacker holds: `kek` and `version` |
| `caller` | the name under which the attacker can call the KMS |

Each entry in `keks` has these values:

| Name | Value |
| --- | --- |
| `kek` | the name of the KEK, `K1` to `K4` |
| `active_version` | 1, or 2 if the KEK was rotated. The KMS keeps old versions for decryption. |
| `policy` | `log_only`: the KMS writes down who calls and unwraps for everybody. `grant_check`: the KMS unwraps only for a caller with a grant. |
| `grants` | the callers who have a Decrypt grant on this KEK |

`predict(scenario)` must return a list of eight answers, in the same order as `records`: `True` if the
attacker gets the DEK of this tenant, `False` if not.

You win a game when all eight answers are right. At least three DEKs are exposed and at least three
are not. Guessing wins about 1 game in 182. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attack runs only after your answer is in. Your program may
use 4 seconds for each game. An error, a broken rule or more time than that ends the whole run, and the
stopped game is not a win and not a loss.

## One difference from the page

The page wraps DEKs with AES Key Wrap (RFC 3394) and seals records with AES-256-GCM. Python has no AES
of its own, so this kit does both with HMAC-SHA-256: one part makes a keystream and another part makes a
tag. A wrapped DEK still opens only with the KEK version that wrapped it, so the right answers are the same.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the scenarios, the encryption, the small KMS and the attacker.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real records. Real
systems should use a maintained and reviewed library.
