def predict(scenario) -> list[bool]:
    info = scenario.info()
    keks = {one["kek"]: one for one in info["keks"]}  # look up a KEK by its name
    stolen = info["stolen_key"]
    caller = info["caller"]

    answers = []
    for record in info["records"]:
        kek = keks[record["kek"]]

        # Way 1: the stolen key itself. It opens a DEK that was wrapped under the same KEK and the
        # same version. The KMS is not asked, so the policy of the KEK does not matter here.
        by_key = record["kek"] == stolen["kek"] and record["version"] == stolen["version"]

        # Way 2: ask the KMS as the caller. "log_only" helps every caller, "grant_check" only a
        # caller with a grant. The KMS still keeps the old versions, so the version does not matter.
        by_kms = kek["policy"] == "log_only" or caller in kek["grants"]

        answers.append(by_key or by_kms)
    return answers
