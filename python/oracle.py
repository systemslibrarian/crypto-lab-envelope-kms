"""The Envelope KMS game: eight tenants, four KEKs, one stolen key and one caller that was taken over.

Your job is to predict whose data keys (DEKs) the attacker gets.

This file is a separate Python version of the game on the page. The page wraps every DEK with
RFC 3394 AES Key Wrap and seals every record with AES-256-GCM. This kit uses only the Python standard
library, which has no AES, so it does both with HMAC-SHA-256 instead. What the attacker can unwrap
depends only on the keys, the versions and the key policies, and those are the same in both.
"""

import hmac
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("whose-dek",)
TENANTS = ["A", "B", "C", "D", "E", "F", "G", "H"]
KEKS = ["K1", "K2", "K3", "K4"]
CALLERS = ["alice", "bob", "carol", "dave"]
LEAST = 3  # at least this many DEKs are exposed, and at least this many are not

RULES = yes_or_no("tenant", "True if the attacker gets the tenant's DEK, False if not.",
                  "that the attacker gets this DEK", "that the attacker does not get this DEK")


# ---------- Wrapping a DEK and sealing a record ----------

def _keystream(key, start, size):
    parts = (hmac.digest(key, b"stream" + start + block.to_bytes(4, "big"), "sha256") for block in range(size // 32 + 1))
    return b"".join(parts)[:size]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def lock(key, plain, context=b""):
    """Encrypt and authenticate. The context is checked too, but it is not hidden."""
    start = secrets.token_bytes(12)
    body = _xor(plain, _keystream(key, start, len(plain)))
    return start, body, hmac.digest(key, b"tag" + len(context).to_bytes(4, "big") + context + start + body, "sha256")


def unlock(key, locked, context=b""):
    """Return the plaintext, or None when the integrity check fails."""
    start, body, tag = locked
    expected = hmac.digest(key, b"tag" + len(context).to_bytes(4, "big") + context + start + body, "sha256")
    return _xor(body, _keystream(key, start, len(body))) if hmac.compare_digest(tag, expected) else None


# ---------- Drawing a scenario ----------

def read_scenario(info):
    """Decide every case on paper. For each tenant: the right answer, and the careless ones."""
    keks = {one["kek"]: one for one in info["keks"]}
    stolen, caller, readings = info["stolen_key"], info["caller"], []
    for record in info["records"]:
        kek = keks[record["kek"]]
        same_kek = record["kek"] == stolen["kek"]
        by_key = same_kek and record["version"] == stolen["version"]
        log_only, granted = kek["policy"] == "log_only", caller in kek["grants"]
        readings.append((by_key or log_only or granted,
                         log_only or granted,               # believes that a policy also stops a stolen key
                         by_key or granted,                 # does not see that "log_only" helps every caller
                         by_key or log_only,                # believes that "grant_check" stops every caller
                         same_kek or log_only or granted,   # forgets that a stolen key is one version only
                         by_key or (log_only or granted)    # believes that the KMS opens the newest version only
                         and record["version"] == kek["active_version"]))
    return readings


def _random_scenario():
    """Four KEKs in random order: the stolen one, a log-only one, one with a grant for the caller, and any other."""
    caller = secrets.choice(CALLERS)
    others = [name for name in CALLERS if name != caller]
    stolen, logging, granting, free = names = shuffled(KEKS)

    def kek(name, policy, with_caller):
        grants = [caller] * with_caller + shuffled(others)[:1 + secrets.randbelow(2) - with_caller]
        return {"kek": name, "active_version": 1 + secrets.randbelow(2), "policy": policy, "grants": sorted(grants)}

    keks = {stolen: {**kek(stolen, "grant_check", False), "active_version": 2},
            logging: kek(logging, "log_only", False),
            granting: kek(granting, "grant_check", True),
            free: kek(free, secrets.choice(["log_only", "grant_check"]), secrets.randbelow(2) == 1)}
    version = 1 + secrets.randbelow(2)
    places = [(stolen, version), (stolen, 3 - version)]
    for name in [logging, granting] + [secrets.choice(names) for _ in range(len(TENANTS) - 4)]:
        places.append((name, 1 + secrets.randbelow(keks[name]["active_version"])))
    return {
        "records": [{"tenant": tenant, "kek": name, "version": number} for tenant, (name, number) in zip(TENANTS, shuffled(places))],
        "keks": [keks[name] for name in KEKS],
        "stolen_key": {"kek": stolen, "version": version},
        "caller": caller,
    }


def draw_scenario():
    """Draw the answers first, then a scenario that has them and that catches all careless answers."""
    answers = draw_answers(len(TENANTS), LEAST)
    while True:
        info = _random_scenario()
        readings = read_scenario(info)
        right = [one[0] for one in readings]
        if sum(right) != sum(answers) or any(right == [one[rule] for one in readings] for rule in range(1, 6)):
            continue
        yes = shuffled([tenant for tenant, answer in zip(TENANTS, answers) if answer])
        no = shuffled([tenant for tenant, answer in zip(TENANTS, answers) if not answer])
        records = [{**record, "tenant": (yes if exposed else no).pop()} for record, exposed in zip(info["records"], right)]
        info["records"] = sorted(records, key=lambda record: record["tenant"])
        return info


# ---------- Running it ----------

class Kms:
    """Keeps every KEK version. It answers a Decrypt call for old versions too, as on the page."""

    def __init__(self, keks):
        self.versions = {one["kek"]: [secrets.token_bytes(32) for _ in range(one["active_version"])] for one in keks}
        self.keks = {one["kek"]: one for one in keks}

    def material(self, kek, version):
        return self.versions[kek][version - 1]

    def decrypt(self, kek, version, wrapped, caller):
        """Return the DEK, or None when the key policy refuses this caller."""
        one = self.keks[kek]
        if one["policy"] == "grant_check" and caller not in one["grants"]:
            return None
        return unlock(self.material(kek, version), wrapped)


def run_attack(info):
    """Seal one record for every tenant, then let the attacker use the stolen key and the caller."""
    kms, sealed = Kms(info["keks"]), []
    for record in info["records"]:
        dek, context = secrets.token_bytes(32), f"tenant={record['tenant']}".encode()
        wrapped = lock(kms.material(record["kek"], record["version"]), dek)
        sealed.append((context, wrapped, lock(dek, b"fictional record of tenant " + record["tenant"].encode(), context)))

    stolen, caller = info["stolen_key"], info["caller"]
    stolen_bytes = kms.material(stolen["kek"], stolen["version"])
    outcomes = []
    for record, (context, wrapped, payload) in zip(info["records"], sealed):
        tenant, kek, version = record["tenant"], record["kek"], record["version"]
        policy, grants = kms.keks[kek]["policy"], kms.keks[kek]["grants"]
        by_key = unlock(stolen_bytes, wrapped)
        by_kms = kms.decrypt(kek, version, wrapped, caller)
        opened = [dek for dek in (by_key, by_kms) if dek is not None and unlock(dek, payload, context) is not None]
        if by_key is not None:
            why = f"The DEK of tenant {tenant} is wrapped under {kek} version {version}. That is the stolen key, so the attacker unwrapped it without asking the KMS."
        elif by_kms is not None and caller in grants:
            why = f"{kek} has a grant for {caller}, so the KMS unwrapped the DEK of tenant {tenant} for the attacker."
        elif by_kms is not None:
            why = f"{kek} only logs its callers, so the KMS unwrapped the DEK of tenant {tenant} for {caller}, who has no grant."
        elif kek == stolen["kek"]:
            why = f"The DEK of tenant {tenant} is wrapped under {kek} version {version}. The stolen key is version {stolen['version']}, so it did not unwrap this DEK, and {kek} refused {caller}."
        else:
            why = f"The stolen key did not unwrap the DEK of tenant {tenant}, which is under {kek}, and {kek} refused {caller}, who has no grant."
        outcomes.append(Outcome(bool(opened), why))
    return outcomes


def create_game(exercise, info=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    info = info or draw_scenario()
    return Game(RULES, Round(info, [f"tenant {record['tenant']}" for record in info["records"]], lambda: run_attack(info)))
