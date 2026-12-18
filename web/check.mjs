import { readFileSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { parse } from "smol-toml";

const read = path => readFileSync(path, "utf8");
const en = parse(read("src/strings.toml"));
const zh = parse(read("src/strings.zh-CN.toml"));
const keys = [...new Set([...Object.keys(en), ...Object.keys(zh)])].sort();
const slots = value => (value.match(/\{[\w.-]+\}/g) ?? []).sort().join(" ");
if (!keys.length) throw Error("Empty translation catalogs");
for (const key of keys) {
  for (const [locale, catalog] of [["en", en], ["zh-CN", zh]]) {
    if (!Object.hasOwn(catalog, key) || typeof catalog[key] !== "string" || !catalog[key].trim()) {
      throw Error(`Missing or invalid translation: ${locale}.${key}`);
    }
  }
  if (slots(en[key]) !== slots(zh[key])) throw Error(`Translation placeholders differ: ${key}`);
}

// Catch literal copy in simple template text nodes and accessible attributes.
// Dynamic expressions are checked by the framework's TypeScript compiler.
for (const path of readdirSync("src", { recursive: true })) {
  if (!/\.(tsx|vue|svelte)$/.test(path)) continue;
  const source = read("src/" + path).replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, "");
  const literal = /(?:<[^<>]+>\s*([^<>{}\n]*\p{L}[^<>{}\n]*)\s*<\/|\s(?:placeholder|title|aria-label|alt)="([^"]*\p{L}[^"]*)")/u.exec(source);
  if (literal) throw Error(`Move UI copy in ${path} to strings*.toml: ${literal[1] ?? literal[2]}`);
}
const types = "export type MessageKey = " + keys.map(key => JSON.stringify(key)).join(" | ") + ";\n";
const output = "src/message-keys.d.ts";
if (!existsSync(output) || read(output) !== types) writeFileSync(output, types);
