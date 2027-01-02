# Synthetic Identity Console — public hosted browser workcell

This folder contains **only public, independently useful and synthetic UI test material**. It has no HLIB product source, no private repository metadata, no real login, no authentication backend, no provider connection, and no production credential or administrative capability.

## Actual experiment
A real Chrome browser launched on a standard public Ubuntu GitHub-hosted runner will connect to a short-lived local HTTP fixture, exercise navigation, search, synthetic persona/grant/certificate flows, receipt lookup, keyboard focus, mobile reflow, dark and forced-color modes, and create ten actual screenshots plus machine-readable test evidence. The screenshots are **synthetic concept evaluation images**, not actual private-product runtime images. No private source crosses this boundary.

## Reproduce
Inside this directory with Node, Python, Chrome/Chromium:
```bash
npm install --no-save --ignore-scripts playwright-core@1.54.2
CHROME_BIN="$(command -v google-chrome || command -v chromium)" node test.mjs
```
Results appear under `results/`. The workflow uploads them for seven days.

## Safety / costs
- Standard public Ubuntu hosted runner only; no larger runners or private Actions minutes.
- Synthetic invented data, loopback-only fixture, no inbound tunnel, no external provider request.
- No GitHub/provider credentials or secrets in runner context. `GITHUB_TOKEN` has contents:read only.
- A failing visual test is evidence for design correction, not authority to check out private sources.
- A successful synthetic fixture **does not** qualify the private identity broker, Windows/TrueNAS authentication, real credential issuance or a production deployment.
