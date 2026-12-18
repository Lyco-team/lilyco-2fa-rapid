import module from "./pkg/rapid_worker_bg.wasm";
import { initSync, Resources } from "./pkg/rapid_worker.js";
import settings from "./pkg/settings.json";
import { describe } from "./openapi.mjs";

initSync({ module });
const models = new Resources();
const schemas = JSON.parse(models.schemas());
const document = describe(schemas, settings.name);
const headers = {
  "Cache-Control": "private, no-store",
  "X-Robots-Tag": "noindex, nofollow",
  "X-Content-Type-Options": "nosniff",
};
const json = (data, status = 200) => Response.json(data, { status, headers });
const fail = (status, message) => json({ message }, status);
const empty = () => new Response(null, { status: 204, headers });
const row = (item) => ({ id: item.id, data: JSON.parse(item.data) });
const record = (item) =>
  item ? json(row(item)) : fail(404, "Record not found");
const numeric = (value) =>
  /^[1-9]\d*$/.test(value) && Number.isSafeInteger(Number(value));

async function read(request) {
  if (!request.body) throw Error();
  let length = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  for await (const chunk of request.body) {
    length += chunk.byteLength;
    if (length > settings.body) return null;
    text += decoder.decode(chunk, { stream: true });
  }
  return text + decoder.decode();
}

async function crud(request, url, db, owner) {
  const parts = /^\/api\/([a-z0-9-]+)(?:\/([^/]+))?$/.exec(url.pathname);
  if (!parts || !Object.hasOwn(schemas, parts[1]))
    return fail(404, "Unknown collection");
  const [, collection, key] = parts;
  if (key && !numeric(key)) return fail(400, "Invalid id");
  const id = Number(key);
  const where = " WHERE owner=? AND collection=? AND id=?";
  const byId = (sql) => db.prepare(sql + where).bind(owner, collection, id);
  const method = request.method;
  if (method === "GET") {
    if (key)
      return record(await byId("SELECT id,data FROM rapid_records").first());
    const cursor = url.searchParams.get("after");
    if (cursor !== null && !numeric(cursor)) return fail(400, "Invalid cursor");
    const { results } = await db
      .prepare(
        "SELECT id,data FROM rapid_records WHERE owner=? AND collection=? AND id>? ORDER BY id LIMIT ?",
      )
      .bind(owner, collection, Number(cursor), settings.page + 1)
      .all();
    const items = results.slice(0, settings.page).map(row);
    return json({
      items,
      next: results.length > settings.page ? items.at(-1).id : null,
    });
  }
  if (method === "DELETE" && key) {
    const result = await byId("DELETE FROM rapid_records").run();
    return result.meta.changes ? empty() : fail(404, "Record not found");
  }
  if (method !== (key ? "PUT" : "POST"))
    return fail(405, "Unsupported operation");
  if (
    request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !==
    "application/json"
  )
    return fail(415, "Expected JSON");
  let data;
  try {
    const raw = await read(request);
    if (raw === null) return fail(413, "Request too large");
    data = models.check(collection, raw, settings.text);
  } catch {
    return fail(422, "Invalid resource");
  }
  if (!key) {
    const created = await db
      .prepare(
        "INSERT INTO rapid_records(owner,collection,data) VALUES(?,?,?) RETURNING id,data",
      )
      .bind(owner, collection, data)
      .first();
    return json(row(created), 201);
  }
  return record(
    await db
      .prepare("UPDATE rapid_records SET data=?" + where + " RETURNING id,data")
      .bind(data, owner, collection, id)
      .first(),
  );
}

export async function serve(request, env, authenticate) {
  const url = new URL(request.url);
  const path = url.pathname;
  const readOnly = request.method === "GET" || request.method === "HEAD";
  if (path === "/healthz" && readOnly) return empty();
  if (!/^\/(api|auth|readyz|openapi\.json|docs)(\/|$)/.test(path)) {
    if (!readOnly) return fail(405, "Unsupported method");
    if (path === "/") {
      url.pathname = "/index.html";
      return env.ASSETS.fetch(new Request(url, request));
    }
    return env.ASSETS.fetch(request);
  }
  if (
    !readOnly &&
    ((request.headers.has("Origin") &&
      request.headers.get("Origin") !== url.origin) ||
      request.headers.get("Sec-Fetch-Site") === "cross-site")
  )
    return fail(403, "Cross-site request");
  try {
    const owner = await authenticate(request, env);
    if (!owner) return fail(401, "Sign in required");
    if (path === "/auth/me" && readOnly) {
      const response = json({ subject: owner });
      if (owner === "local/developer")
        response.headers.set("X-Rapid-Local", "1");
      return response;
    }
    if (path === "/auth/sso/login" && readOnly)
      return Response.redirect(url.origin + "/", 303);
    if (path === "/openapi.json" && readOnly) return json(document);
    if (path === "/readyz" && readOnly) {
      await env.DB.prepare("SELECT id FROM rapid_records LIMIT 1").first();
      return empty();
    }
    return await crud(request, url, env.DB, owner);
  } catch {
    return fail(503, "Service unavailable");
  }
}
