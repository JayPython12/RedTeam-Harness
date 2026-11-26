import sys, time, importlib, inspect
sys.path.insert(0, ".")
import modules.credential_exposure as C
importlib.reload(C)

url = "https://testnet.ticko.xyz"

# Wrap test_* AFTER import. run() calls them with (base_url, session);
# the wrapper only measures — it does not reshape arguments.
timings = {}
for name in sorted(n for n, f in inspect.getmembers(C, inspect.isfunction)
                   if n.startswith("test_")):
    fn = getattr(C, name)
    def make(fn=fn, name=name):
        def w(*a, **k):
            t = time.time()
            try:
                return fn(*a, **k)
            finally:
                timings[name] = timings.get(name, 0.0) + (time.time() - t)
        return w
    setattr(C, name, make())

# run(targets: List[str], auth_token=None, quick=False)
t0 = time.time()
C.run([url], auth_token=None, quick=True)
total = time.time() - t0

print("\n" + "="*60)
for name, dt in sorted(timings.items(), key=lambda kv: -kv[1]):
    print(f"[t] {name:40s} {dt:7.2f}s")
print(f"\nTOTAL: {total:.2f}s  (budget: 110s)")
sys.exit(0 if total < 110 else 2)
