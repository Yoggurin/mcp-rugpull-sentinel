# Creates Cloudflare D1 database, applies migrations/0001_init.sql, and deploys with D1 binding.
# Requires CLOUDFLARE_API_TOKEN with D1:Edit permission.
npx wrangler d1 create mcp-rugpull-sentinel-db
npx wrangler d1 migrations apply mcp-rugpull-sentinel-db --remote --config wrangler.d1.jsonc
npx wrangler deploy --config wrangler.d1.jsonc
