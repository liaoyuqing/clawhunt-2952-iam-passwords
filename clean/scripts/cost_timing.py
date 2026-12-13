import time

from app.iam import passwords

start = time.perf_counter()
stored = passwords.hash_password("Tr0ub4dor&3-Halcyon", cost=12)
hash_seconds = time.perf_counter() - start

check_start = time.perf_counter()
verified = passwords.verify_password("Tr0ub4dor&3-Halcyon", stored).password_ok
verify_seconds = time.perf_counter() - check_start

print("command: python scripts/cost_timing.py   (one hash and one verify at cost 12)")
print(f"hash_cost12_seconds={hash_seconds:.3f}")
print(f"verify_cost12_seconds={verify_seconds:.3f}")
print(f"verified={verified}")
