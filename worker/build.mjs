import { readFileSync, writeFileSync } from "node:fs";
import { parse } from "smol-toml";

const config = JSON.parse(readFileSync("wrangler.json", "utf8"));
const { project, http, resources } = parse(
  readFileSync("../Rapid.toml", "utf8"),
);
if (!project.name || config.main !== "index.mjs")
  throw Error("Invalid project or production entry point");
function limit(value, max) {
  if (!Number.isInteger(value) || value < 1 || value > max)
    throw Error("Invalid Rapid.toml resource limit");
  return value;
}
writeFileSync(
  "pkg/settings.json",
  JSON.stringify({
    name: project.name,
    body: limit(http.max_body_bytes, 1048576),
    text: limit(resources.max_text_bytes, 65535),
    page: limit(resources.page_size, 1000),
  }),
);
const binding = config.d1_databases.find((db) => db.binding === "DB");
if (!binding) throw Error("Missing D1 binding DB");
if (process.argv[2] === "publish") {
  if (
    !/^[a-z0-9-]+$/.test(config.vars.ACCESS_TEAM ?? "") ||
    !config.vars.ACCESS_AUD?.trim() ||
    !binding.database_id ||
    binding.database_id.startsWith("00000000-0000") ||
    binding.remote ||
    !config.routes?.length ||
    config.workers_dev !== false
  )
    throw Error(
      "Set Access team, audience, production routes and D1 database ID before publishing",
    );
}
// Development never imports production bindings or routes.
writeFileSync(
  "wrangler.local.json",
  JSON.stringify({
    name: config.name,
    main: "local.mjs",
    compatibility_date: config.compatibility_date,
    assets: config.assets,
    workers_dev: false,
    preview_urls: false,
    d1_databases: [
      {
        binding: "DB",
        database_name: config.name,
        database_id: "00000000-0000-0000-0000-000000000000",
      },
    ],
  }),
);
