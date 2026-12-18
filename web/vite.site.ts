import { readFileSync } from "node:fs";
import { parse } from "smol-toml";
import type { Plugin } from "vite";

const languages = ["en", "zh-CN"] as const;
type Language = typeof languages[number];
const page = (locale: Language) => `about/${locale}.html`;
const escape = (value: string) => value.replaceAll("&", "&amp;").replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;").replaceAll('"', "&quot;");

function copy(value: unknown, locale: Language) {
  const string = (key: string) => {
    const field = value && typeof value === "object" ? Reflect.get(value, key) : undefined;
    if (typeof field !== "string" || !field.trim() || /[\r\n]/.test(field)) {
      throw Error(`site.toml requires one line of text for ${locale}.${key}`);
    }
    return field.trim();
  };
  return { title: string("title"), description: string("description"), body: string("body"), language: string("language") };
}

function overview(origin: string, locale: Language, content: ReturnType<typeof copy>, otherLabel: string) {
  const url = origin + "/" + page(locale);
  const other = locale === "en" ? "zh-CN" : "en";
  const title = escape(content.title);
  const description = escape(content.description);
  const schema = JSON.stringify({
    "@context": "https://schema.org", "@type": "WebPage", url, inLanguage: locale,
    name: content.title, description: content.description,
  }).replaceAll("<", "\\u003c");
  return `<!doctype html>
<html lang="${locale}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description}">
<link rel="canonical" href="${url}">
${languages.map(lang => `<link rel="alternate" hreflang="${lang}" href="${origin}/${page(lang)}">`).join("\n")}
<link rel="alternate" hreflang="x-default" href="${origin}/${page("en")}">
<meta property="og:type" content="website">
<meta property="og:title" content="${title}">
<meta property="og:url" content="${url}">
<meta property="og:description" content="${description}">
<script type="application/ld+json">${schema}</script>
<style>
:root{color-scheme:light dark;color:#222033;background:#fff;font:112.5%/1.7 system-ui,sans-serif}
a{color:#4e28b5}
@media(prefers-color-scheme:dark){:root{color:#eeeaf7;background:#15131e}a{color:#c8b5ff}}
main{margin:8vh auto;max-width:62ch;padding:1rem 1rem max(2rem,env(safe-area-inset-bottom));overflow-wrap:anywhere}
h1{line-height:1.25} a{display:inline-block;padding:.6rem 0} a:focus-visible{outline:3px solid currentColor}
</style>
</head>
<body><main>
<a lang="${other}" hreflang="${other}" href="/${page(other)}">${escape(otherLabel)}</a>
<h1>${title}</h1><p><strong>${description}</strong></p><p>${escape(content.body)}</p>
</main></body></html>\n`;
}

function assets() {
  const site = parse(readFileSync("site.toml", "utf8"));
  const files = new Map([["robots.txt", "User-agent: *\nDisallow: /\n"]]);
  if (site.origin === "") return files;
  if (typeof site.origin !== "string") throw Error("Missing site.toml origin");
  const base = new URL(site.origin);
  if (base.protocol !== "https:" || ![base.origin, base.origin + "/"].includes(site.origin)) {
    throw Error("site.toml origin must be an HTTPS origin without credentials, path, query or fragment");
  }
  const { origin } = base;
  const localized = { en: copy(site.en, "en"), "zh-CN": copy(site["zh-CN"], "zh-CN") };
  const urls = [];
  const summaries = [];
  for (const lang of languages) {
    const content = localized[lang];
    const url = origin + "/" + page(lang);
    files.set(page(lang), overview(origin, lang, content, localized[lang === "en" ? "zh-CN" : "en"].language));
    urls.push(`  <url><loc>${escape(url)}</loc></url>`);
    const plain = (value: string) => escape(value).replace(/[\\[\]()*_`]/g, "\\$&");
    summaries.push(`- [${plain(content.title)} (${lang})](${url}): ${plain(content.description)}`);
  }
  files.set("robots.txt", [
    "User-agent: *", "Disallow: /", ...languages.map(lang => "Allow: /" + page(lang) + "$"),
    "Allow: /llms.txt$", "Allow: /sitemap.xml$", "Sitemap: " + origin + "/sitemap.xml", "",
  ].join("\n"));
  files.set("sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.join("\n")}
</urlset>\n`);
  files.set("llms.txt", `# ${base.hostname}\n\n## Pages\n\n${summaries.join("\n")}\n`);
  return files;
}

export function sitePlugin(): Plugin {
  return {
    name: "rapid-public-pages",
    generateBundle() {
      for (const [fileName, source] of assets()) this.emitFile({ type: "asset", fileName, source });
    },
    configureServer(server) {
      const files = assets();
      server.middlewares.use((req, res, next) => {
        const path = req.url?.split("?")[0].slice(1) ?? "";
        const body = files.get(path);
        if (!body) return next();
        const type = path.endsWith(".xml") ? "application/xml" : path.endsWith(".html") ? "text/html" : "text/plain";
        res.setHeader("Content-Type", type + "; charset=utf-8");
        res.end(body);
      });
    },
  };
}
