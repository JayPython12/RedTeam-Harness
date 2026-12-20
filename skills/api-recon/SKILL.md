---
name: api-recon
description: Authorized API surface reconnaissance for SPAs, MPAs and runtime
  JavaScript: endpoints, methods, parameters, frontend routes, JS chunks and
  credential-free browser stubbing to reach post-login shells.
---

# API Recon (harness adaptation)

Discover backend APIs, frontend routes and parameter candidates without moving
into vulnerability testing. Use `--scope FILE` or explicit `--unscoped` on all
network helpers; destructive links/actions stay skipped.

## Workflow

```bash
# SPA / JS bundle static harvest
python3 discover_http.py -t https://app.example -o recon/ --scope scope.yaml

# MPA fallback (server-rendered forms/links/inline ajax)
python3 spider_mpa.py -t https://app.example -o recon/ --scope scope.yaml

# Credential-free runtime pass: mock auth/menu stubs, neutralise fake auth codes
python3 discover_http.py -t https://app.example -o recon/ --scope scope.yaml \
  --runtime --runtime-pages "/dashboard,/orders" \
  --runtime-config recon/runtime-config.json

# Permission-tree restoration when menus/modules stay blank
python3 extract_route_map.py recon/js recon/
python3 build_perm_tree.py recon/js recon/ --config recon/runtime-config.json
```

## Outputs

| File | Meaning |
|---|---|
| `endpoints.txt`, `api_static.txt`, `paths_other.txt` | discovered endpoint paths |
| `routes.txt`, `routes.json`, `frontend_routes.json` | frontend routes + method/path/params |
| `chunkmap.txt` | JS chunk basenames observed/fetched |
| `param_candidates.json`, `params_merged.json` | parameter fields with source/confidence |
| `runtime_routes.json` | method/path/params captured in headless Chrome |
| `site_map.json` | merged site/API/parameter map + limitations |
| `forms.txt`, `links.txt`, `api_inline.txt` | MPA crawl artifacts |
| `route_map.json`, `permissions_tree.json`, `*_stub.json` | permission restoration fixtures |

## Runtime stub config

`--runtime-config` accepts JSON with `cookies`, `localStorage`, `stubs`
(`match` regex + `body`), `neutralize` (`fields`, `success`, `flags`), `forward`,
`routes`, and `apiPattern`. Synthetic auth cookies are never real credentials.
For a real authorised session use `--runtime-storage` or `auth_browser.py`.

## Parameter confidence

- **high**: static call site + runtime observation
- **medium**: static call site only, or one source
- **low**: route known but no field candidate yet

Note interactive tabs/modals and limitations honestly; do not claim full
coverage after one automated pass.
