export function describe(schemas, name) {
  const paths = {};
  const integer = { type: "integer", minimum: 1 };
  const response = (description, schema) =>
    schema
      ? { description, content: { "application/json": { schema } } }
      : { description };
  for (const [collection, schema] of Object.entries(schemas)) {
    if (!/^[a-z][a-z0-9-]{0,47}$/.test(collection))
      throw Error("Invalid collection");
    const base = "/api/" + collection;
    const row = {
      type: "object",
      properties: { id: integer, data: schema },
      required: ["id", "data"],
    };
    const page = {
      type: "object",
      properties: {
        items: { type: "array", items: row },
        next: { type: ["integer", "null"] },
      },
      required: ["items", "next"],
    };
    const requestBody = {
      required: true,
      content: { "application/json": { schema } },
    };
    paths[base] = {
      get: {
        operationId: "list_" + collection,
        parameters: [{ name: "after", in: "query", schema: integer }],
        responses: { 200: response("Page", page) },
      },
      post: {
        operationId: "create_" + collection,
        requestBody,
        responses: { 201: response("Created", row) },
      },
    };
    paths[base + "/{id}"] = {
      parameters: [{ name: "id", in: "path", required: true, schema: integer }],
      get: {
        operationId: "get_" + collection,
        responses: { 200: response("Record", row) },
      },
      put: {
        operationId: "update_" + collection,
        requestBody,
        responses: { 200: response("Updated", row) },
      },
      delete: {
        operationId: "delete_" + collection,
        responses: { 204: response("Deleted") },
      },
    };
  }
  return {
    openapi: "3.1.0",
    info: { title: name, version: "0.1.0" },
    "x-rapid-storage": "d1",
    paths,
  };
}
