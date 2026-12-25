"""Finds the word "secret", and saves what follows it. ``options`` can make it misbehave."""

import time

from deadduck_plugin import RESULT, SAMPLE, Result, offset, request

options = request()["options"]
if options.get("sleep"):
    time.sleep(60)
result = Result()
with SAMPLE.open("rb") as file:
    data = file.read(1024 * 1024)
    if file.read(1):
        result.incomplete("only the first 1 MB was read")
result.facts["first_byte"] = data[0] if data else None
start = data.find(b"secret")
if start >= 0:
    length = 10**9 if options.get("lie") else 6
    result.finding("Contains a secret", "low", "high", [offset(start, length)])
    result.new_file("../../after\x00").write_bytes(data[start + 6 : start + 16])
result.save()
if options.get("garbage"):
    RESULT.write_bytes(b"\xff{[")
if options.get("crash"):
    raise SystemExit(3)
