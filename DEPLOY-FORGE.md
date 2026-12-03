# Deploying `SVA-Forge Guard` to Atlassian Cloud

> **Open-Source Dependency Disclosure:** `SVA-Forge Guard` depends on [`@eyeoverthink/sva-gate@^1.0.0`](https://www.npmjs.com/package/@eyeoverthink/sva-gate) (Apache-2.0), a zero-dependency Node.js/browser cryptographic & epistemic verification library published by EyeOverThink.

## Prerequisites

1. **Node.js Runtime:** `manifest.yml` targets `nodejs22.x`. Notice `@forge/cli` itself currently enforces **`Node.js ^22.23.4 || ^24.22.1 || >=26.12.1`** (if running an older local patch such as `v24.11.1`, run `winget upgrade OpenJS.NodeJS` or switch via `nvm use 22` before running `forge` commands).
2. **Atlassian Forge CLI** (`npm install -g @forge/cli`).
3. An Atlassian developer cloud site with Jira, Confluence, and Rovo enabled.

## Step-by-Step Deployment

```bash
# 1. Install dependencies and verify manifest + unit tests locally
npm install
npm run verify-manifest
npm test

# 2. Authenticate with Atlassian Cloud (opens browser or uses API token)
forge login

# 3. Register a unique App ID inside manifest.yml (replaces placeholder ari:cloud:ecosystem::app/0000...)
forge register

# 4. Deploy to development environment
forge deploy

# 5. Install onto your Jira + Confluence Cloud site
forge install --product jira
forge install --product confluence
```

## Offline Judge Simulator (No Atlassian Tenant Required)

To inspect every cryptographic proof, secret-sealing flow, and RFC hallucination check without installing into an Atlassian tenant first, open the offline static GitHub Pages simulator:

https://eyeoverthink.github.io/sva-forge-guard/
