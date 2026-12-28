# Deployment

This repository is connected to the Cloudflare Pages project `airanlab`.

Production branch: `main`.

Build command: none (static HTML).

Output directory: `/`.

Every push to `main` is configured to trigger a production deployment.

Pages Functions bindings (preview and production):

- `DB`: D1 database `airan-students`.
- `AI`: Cloudflare Workers AI binding.

The D1 binding is required by the `/api/*` routes for authentication, enrollments, lesson progress and AI tutor history.
