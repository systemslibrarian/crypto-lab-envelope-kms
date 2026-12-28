def predict(scenario) -> list[bool]:
    info = scenario.info()
    print("stolen key:", info["stolen_key"])
    print("the attacker can call the KMS as:", info["caller"])
    for kek in info["keks"]:
        print(kek)

    answers = []
    for record in info["records"]:
        print("tenant", record["tenant"], "uses", record["kek"], "version", record["version"])
        # TODO: decide whether the attacker gets the DEK of this tenant.
        # First: does the stolen key open it? Then: does the KMS open it for this caller?
        answers.append(False)

    # One answer for each tenant, in this order: True if the attacker gets the DEK.
    # For now this says that no DEK is exposed.
    return answers
