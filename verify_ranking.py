#!/usr/bin/env python3
"""Behavioural tests for consumer-aware route ranking."""
import sys

sys.path.insert(0, ".")
import route_rank

ROUTES = [
    {"method": "GET", "path": "/socket.io/", "params": ["EIO", "transport"],
     "source": "runtime"},
    {"method": "POST", "path": "/data-export", "state_changing": True,
     "source": "har"},
    {"method": "POST", "path": "/rest/deluxe-membership",
     "state_changing": True},
    {"method": "GET", "path": "/main.js"},
    {"method": "GET", "path": "/"},
    {"method": "GET", "path": "/10"},
    {"method": "GET", "path": "/rest/basket/1", "params": ["t"],
     "object_hint": True, "source": "runtime"},
    {"method": "GET", "path": "/rest/basket/${t}/coupon/${i}",
     "params": ["t", "i"], "source": "runtime"},
    {"method": "GET", "path": "/rest/products/search", "params": ["q"],
     "source": "runtime"},
]


def check(label, ok):
    print(f"[{'PASS' if ok else 'FAIL'}] {label}")
    return bool(ok)


def paths(ranked):
    return [r["path"] for r in ranked]


def main():
    results = []
    authz = route_rank.rank_for("authz", ROUTES)
    injection = route_rank.rank_for("injection", ROUTES)
    flow = route_rank.rank_for("flow", ROUTES)

    a, i, f = paths(authz), paths(injection), paths(flow)
    results.append(check("authz filters non-GET routes",
                         "/data-export" not in a and
                         "/rest/deluxe-membership" not in a))
    results.append(check("authz filters streaming transport",
                         "/socket.io/" not in a))
    results.append(check("authz puts object route first",
                         a and a[0] == "/rest/basket/1"))
    results.append(check("authz root object outranks derived view",
                         "/rest/basket/1" in a and
                         "/rest/basket/${t}/coupon/${i}" in a and
                         a.index("/rest/basket/1") <
                         a.index("/rest/basket/${t}/coupon/${i}")))
    results.append(check("injection filters non-GET routes",
                         "/data-export" not in i))
    results.append(check("injection filters streaming transport",
                         "/socket.io/" not in i))
    results.append(check("injection puts parameterized search high",
                         i and i[0] in ("/rest/basket/1",
                                        "/rest/products/search")))
    results.append(check("flow prefers state-changing route",
                         f and f[0] == "/data-export"))
    results.append(check("static assets excluded",
                         "/main.js" not in a and "/main.js" not in i))
    results.append(check("numeric-only route de-prioritised",
                         "/10" in a and a.index("/10") > a.index("/rest/products/search")))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
