# Airlock AI

Airlock AI is a privacy-first, client-side safe pasteboard for AI workflows.  
It helps you detect and sanitize sensitive text before sharing prompts, logs, notes, or tickets with LLMs.

## Why this exists

Teams move fast and often paste raw text into AI tools. Airlock AI adds a quick safety checkpoint:

- Analyze text locally in your browser (no backend, no signup, no uploads)
- Detect likely secrets and identifiers with practical heuristics
- Apply one-click masking/redaction suggestions
- Export sanitized output for safer LLM usage

## Features

- Vite + React + TypeScript static web app
- Local detection heuristics for:
  - Email addresses
  - Phone numbers
  - Credit card-like strings (with Luhn checksum validation)
  - API keys/tokens/common secret formats
  - URLs
  - IPv4 addresses
  - Name/organization cues (heuristic)
  - Custom user-defined high-risk terms
- Findings grouped by category with severity labels and explanations
- Category-level on/off toggles for selective redaction
- Before/after output panes with copy and download actions
- Empty state and sample text loader

## Local development

```bash
npm install
npm run dev
```

App runs at the local Vite URL shown in terminal.

## Build

```bash
npm run build
```

Production assets are generated in `dist/`.

## Deployment (static)

This app is static-deployable and works on:

- GitHub Pages
- Netlify
- Vercel (static output)
- Cloudflare Pages
- Any static file host

Deploy the contents of `dist/` after running the build.

## Notes

- Detection is heuristic-based and intentionally conservative.
- Always manually review sanitized output before sharing externally.

## License

MIT. See [LICENSE](./LICENSE).
