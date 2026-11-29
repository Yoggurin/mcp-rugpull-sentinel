# Workspace Rules: 10-centinela-anti-rugpull-mcp

## Alcance y Reglas de Dominio (Edición 2027)
GitHub Action + vigilante horario en Cloudflare Workers contra mutaciones maliciosas en `tools/list` ([ataques MCP Rug Pull](https://pipelab.org/learn/mcp-security/)) cobrado vía Paddle.

## Reglas Permanentes de Ejecución en Antigravity 2.0 Ultra
- Ejecuta en modo **Orchestrator** y valida visual y funcionalmente en el [navegador Chrome integrado](https://nimbalyst.com/blog/antigravity-ide-review/) antes de finalizar.
- Cero secretos ni API keys en el código fuente; usa `.env` y genera siempre `.env.example`.
- En todo servidor o conector MCP, además de la respuesta estándar en texto/JSON para retrocompatibilidad total, implementa cuando aporte valor visual un recurso interactivo `ui://` (`text/html;profile=mcp-app`) siguiendo la extensión oficial estable [`MCP Apps` (`io.modelcontextprotocol/ui`)](https://eseospace.com/blog/mcp-apps-extension/).
- Incluye siempre comando de verificación real (`npm run test:live` o `pytest tests/test_live.py`) listo para programar cada madrugada con `/automation` ([Reglas oficiales de Google Antigravity](https://antigravity.google/docs/rules/)).
