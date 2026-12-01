"""esql_mcp — an ES|QL tool for the analyst, as a standalone MCP server.

Why this exists
---------------
``@elastic/mcp-server-elasticsearch`` 0.3.1 (latest on npm as of 2026-10-10)
exposes exactly four tools: ``list_indices``, ``get_mappings``, ``search`` and
``get_shards``. There is no ``esql`` tool, and the string does not appear
anywhere in the package. The spike note in ``docs/opencode-spike-findings.md``
lists ``esql`` in that surface; that is wrong as shipped.

The gap is expensive. Hunting at enterprise scale is aggregate-first, and
``STATS ... BY`` is one line of ES|QL against a nested Query DSL aggregation
object that open-weight models reliably get wrong. Measured 2026-10-10 on
this corpus: a model spent 4 of its 13 tool calls failing to nest ``aggs``,
narrating "AGAIN, I am making the same aggregation mistake".

ES|QL itself is fine — GA since 8.11 and verified against the deployment's
8.15 via ``POST /_query``. Only the tool surface was missing.

Why MCP rather than an OpenCode plugin
--------------------------------------
An OpenCode plugin was tried first and could not be loaded: the bundled
runtime cannot resolve ``@opencode-ai/plugin`` from a project-local
``node_modules``, failing with ``Cannot find package`` even after a clean
install. MCP is the project's declared tool protocol, the transport is
already proven in this stack, and a server works for every MCP client rather
than only OpenCode — which matters because the CONOPS specifies more than one
analyst interface.

Run: ``python -m esql_server``  (stdio)
Env: ``ES_URL`` (default http://localhost:9200), ``ES_API_KEY`` (optional),
``ESQL_MAX_ROWS`` (default 200).
"""
from __future__ import annotations

import csv
import io
import json
import os
import urllib.error
import urllib.request

from mcp.server import MCPServer

ES_URL = os.environ.get("ES_URL", "http://localhost:9200").rstrip("/")
ES_API_KEY = os.environ.get("ES_API_KEY", "")
# Rows land in the analyst's context window, so bound them here as well as in
# the query. A model that forgets LIMIT should be told it was cut, not have
# the context blown out from under it.
MAX_ROWS = int(os.environ.get("ESQL_MAX_ROWS", "200"))

EMPTY_NOTE = (
    "0 rows.\n\n"
    "An empty result may mean the data is absent — or that the time window "
    "missed the data, or that a field name or index is wrong. Check the "
    "index's true MIN/MAX @timestamp and its mappings before concluding "
    "absence."
)


def _post_query(query: str) -> tuple[int, str]:
    body = json.dumps({"query": query}).encode()
    req = urllib.request.Request(
        f"{ES_URL}/_query?format=json", data=body, method="POST",
        headers={"Content-Type": "application/json"},
    )
    if ES_API_KEY:
        req.add_header("Authorization", f"ApiKey {ES_API_KEY}")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def run_esql(query: str) -> str:
    query = (query or "").strip()
    if not query:
        return "Error: query is required."

    try:
        status, raw = _post_query(query)
    except Exception as e:  # noqa: BLE001 — surface any transport failure as text
        return f"Error: could not reach Elasticsearch at {ES_URL}: {e}"

    if status >= 400:
        # Surface Elasticsearch's own parse error verbatim. This is the point
        # of the tool: a model can only correct a query if it is told exactly
        # what was wrong with it.
        try:
            err = json.loads(raw).get("error", {})
            reason = err.get("reason") or (err.get("root_cause") or [{}])[0].get("reason")
        except (ValueError, AttributeError, IndexError):
            reason = None
        return f"ES|QL error (HTTP {status}): {reason or raw[:600]}"

    try:
        parsed = json.loads(raw)
    except ValueError:
        return f"Error: Elasticsearch returned a non-JSON response: {raw[:400]}"

    cols = [c.get("name", "") for c in parsed.get("columns", [])]
    vals = parsed.get("values", [])
    if not cols:
        return "Query succeeded but returned no columns."
    if not vals:
        return EMPTY_NOTE

    shown = vals[:MAX_ROWS]
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(cols)
    for row in shown:
        w.writerow(["" if v is None else
                    json.dumps(v) if isinstance(v, (dict, list)) else v
                    for v in row])
    out = buf.getvalue().rstrip("\n")
    if len(vals) > len(shown):
        out += (f"\n\n--- showing {len(shown)} of {len(vals)} rows; "
                "lower LIMIT or aggregate further. ---")
    return out


def create_server() -> MCPServer:
    server = MCPServer("esql")

    @server.tool()
    async def esql(query: str) -> str:
        """Run an ES|QL query and get rows back. Use this for ALL aggregation.

        ES|QL is pipe syntax and is the right way to find candidates before
        retrieving any records. `STATS ... BY` replaces nested Query DSL
        aggregations entirely.

        Examples:
          FROM windows-sysmon | STATS first = MIN(@timestamp), last = MAX(@timestamp)
          FROM windows-sysmon | STATS n = COUNT(*) BY ParentImage, Image | SORT n ASC | LIMIT 50
          FROM zeek-conn | STATS c = COUNT(*) BY id.resp_h | SORT c DESC | LIMIT 20

        Args:
            query: The ES|QL query. Starts with FROM <index>. Pipes: WHERE,
                STATS <agg> BY <fields>, SORT, LIMIT, KEEP, EVAL, DISSECT.

        Returns CSV — a header row of column names, then data rows.
        """
        return run_esql(query)

    return server


def main() -> None:
    create_server().run(transport="stdio")


if __name__ == "__main__":
    main()
