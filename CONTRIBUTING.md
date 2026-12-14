# Contributing to VibeFortify

Contributions that strengthen security coverage, fix edge cases, or add framework adapters (Fastify, Hono, Drizzle, Python/FastAPI, etc.) are welcome!

## Guidelines

1. **Keep `SKILL.md` lean:** Put detailed code examples and deep-dives inside `skills/<skill-name>/references/` so agents only load what they need.
2. **Strict TypeScript & real-world correctness:**
   - No `any` types, no `require()` in ESM TypeScript, and no mixing Express `Request` with Web Fetch `Request`.
   - Test or type-check non-trivial code snippets before submitting.
3. **Link & hygiene checks:**
   - Every relative `./` link in `README.md` and `SKILL.md` must resolve to an existing file.
   - Never commit `.env` files, real tokens, or private keys.
4. **Update `CHANGELOG.md`:** Add an entry under an `## [Unreleased]` section describing your addition or fix.

## Pull Request Process

1. Fork the repository and create a feature branch (`feat/...` or `fix/...`).
2. Make your changes and verify markdown links and JSON formatting (`plugin.json`).
3. Open a Pull Request using the PR template—GitHub Actions will automatically run validation checks.
