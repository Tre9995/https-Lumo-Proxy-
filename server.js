
const http = require("http");
const https = require("https");
const dns = require("dns");
const net = require("net");
const crypto = require("crypto");

const { getQuickJS } = require("quickjs-emscripten");

const KEY = process.env.PROXY_KEY || "";
const PORT = process.env.PORT || 8080;
const MAX_BYTES = 5 * 1024 * 1024;
const LIMIT_PER_MIN = 300;
const PROVIDER_TIMEOUT = 25000;

const ORIGINS = (process.env.ALLOWED_ORIGIN || "")
  .split(",")
  .map(s => s.trim().replace(/\/$/, ""))
  .filter(Boolean);

const ECLIPSIA_MANIFEST =
  "https://plugin.eclipsia.dpdns.org/manifest.json";

const PROVIDER_HOSTS = new Set([
  "cdn.eclipsia.dpdns.org",
  "cbcdn.githack.com"
]);

const hits = new Map();
let quickJSModule = null;
let manifestCache = null;
let manifestCacheTime = 0;

// --------------------------------------------------
// IP address protection
// --------------------------------------------------

function isPrivate(ip) {
  ip = String(ip).toLowerCase();

  if (ip.startsWith("::ffff:")) {
    ip = ip.slice(7);
  }

  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);

    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 192 && b === 0)
    );
  }

  if (net.isIPv6(ip)) {
    return (
      ip === "::" ||
      ip === "::1" ||
      ip.startsWith("fc") ||
      ip.startsWith("fd") ||
      ip.startsWith("fe8") ||
      ip.startsWith("fe9") ||
      ip.startsWith("fea") ||
      ip.startsWith("feb") ||
      ip.startsWith("ff")
    );
  }

  return true;
}

function safeLookup(host, opts, cb) {
  dns.lookup(host, opts, (err, addr, fam) => {
    if (err) return cb(err);

    const list = Array.isArray(addr)
      ? addr
      : [{ address: addr, family: fam }];

    for (const item of list) {
      if (isPrivate(item.address)) {
        return cb(new Error("Blocked address"));
      }
    }

    cb(null, addr, fam);
  });
}

// --------------------------------------------------
// Safe HTTP fetch
// --------------------------------------------------

function requestUrl(target, headers = {}, hops = 0) {
  return new Promise((resolve, reject) => {
    let url;

    try {
      url = new URL(target);
    } catch {
      return reject(new Error("Invalid URL"));
    }

    if (!["http:", "https:"].includes(url.protocol)) {
      return reject(new Error("Unsupported protocol"));
    }

    if (url.username || url.password) {
      return reject(new Error("URL credentials are not allowed"));
    }

    const host = url.hostname.replace(/^\[|\]$/g, "");

    if (net.isIP(host) && isPrivate(host)) {
      return reject(new Error("Blocked address"));
    }

    const lib = url.protocol === "https:" ? https : http;

    const req = lib.request(
      url,
      {
        method: "GET",
        headers: {
          "user-agent": "Lumo-Proxy/1.0",
          accept: "application/json,*/*",
          ...headers
        },
        lookup: safeLookup,
        timeout: 15000
      },
      res => {
        if (
          [301, 302, 303, 307, 308].includes(res.statusCode) &&
          res.headers.location
        ) {
          res.resume();

          if (hops >= 5) {
            return reject(new Error("Too many redirects"));
          }

          return resolve(
            requestUrl(
              new URL(res.headers.location, url).toString(),
              headers,
              hops + 1
            )
          );
        }

        const chunks = [];
        let size = 0;

        res.on("data", chunk => {
          size += chunk.length;

          if (size > MAX_BYTES) {
            req.destroy();
            return reject(new Error("Response too large"));
          }

          chunks.push(chunk);
        });

        res.on("end", () => {
          resolve({
            status: res.statusCode,
            type:
              res.headers["content-type"] ||
              "application/octet-stream",
            body: Buffer.concat(chunks)
          });
        });

        res.on("error", reject);
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("Request timeout"));
    });

    req.on("error", reject);
    req.end();
  });
}

function get(target) {
  return requestUrl(target);
}

// --------------------------------------------------
// Authentication
// --------------------------------------------------

const sha = value =>
  crypto.createHash("sha256").update(String(value)).digest();

function keyOk(given) {
  return (
    KEY.length > 0 &&
    crypto.timingSafeEqual(sha(given), sha(KEY))
  );
}

// --------------------------------------------------
// Rate limiting
// --------------------------------------------------

function limited(ip) {
  const now = Date.now();

  const h = hits.get(ip) || {
    n: 0,
    t: now
  };

  if (now - h.t > 60000) {
    h.n = 0;
    h.t = now;
  }

  h.n++;
  hits.set(ip, h);

  return h.n > LIMIT_PER_MIN;
}

// --------------------------------------------------
// Eclipsia manifest
// --------------------------------------------------

async function getManifest(force = false) {
  if (
    !force &&
    manifestCache &&
    Date.now() - manifestCacheTime < 300000
  ) {
    return manifestCache;
  }

  const result = await get(ECLIPSIA_MANIFEST);

  if (result.status !== 200) {
    throw new Error("Eclipsia manifest unavailable");
  }

  const data = JSON.parse(result.body.toString("utf8"));

  if (!data || !Array.isArray(data.scrapers)) {
    throw new Error("Invalid Eclipsia manifest");
  }

  manifestCache = data;
  manifestCacheTime = Date.now();

  return data;
}

function validProviderUrl(filename) {
  try {
    const url = new URL(filename);

    return (
      url.protocol === "https:" &&
      PROVIDER_HOSTS.has(url.hostname)
    );
  } catch {
    return false;
  }
}

async function getProvider(providerId) {
  if (!/^[a-z0-9_-]+$/i.test(providerId)) {
    throw new Error("Invalid provider ID");
  }

  const manifest = await getManifest();

  const provider = manifest.scrapers.find(
    item =>
      item.id === providerId &&
      item.enabled === true
  );

  if (!provider) {
    throw new Error("Provider not found or disabled");
  }

  if (!validProviderUrl(provider.filename)) {
    throw new Error("Provider URL is not allowed");
  }

  const result = await get(provider.filename);

  if (result.status !== 200) {
    throw new Error("Provider download failed");
  }

  return {
    details: provider,
    source: result.body.toString("utf8")
  };
}

// --------------------------------------------------
// QuickJS setup
// --------------------------------------------------

async function getRuntimeModule() {
  if (!quickJSModule) {
    quickJSModule = await getQuickJS();
  }

  return quickJSModule;
}

// --------------------------------------------------
// Execute a provider in an isolated QuickJS context
// --------------------------------------------------

async function executeProvider(source, tmdbId, mediaType) {
  const QuickJS = await getRuntimeModule();
  const vm = QuickJS.newContext();

  let fetchFunction;
  let promiseHandle;

  try {
    vm.runtime.setMemoryLimit(32 * 1024 * 1024);

    vm.runtime.setMaxStackSize(1024 * 1024);

    const moduleHandle = vm.newObject();
    const exportsHandle = vm.newObject();

    vm.setProp(moduleHandle, "exports", exportsHandle);
    vm.setProp(vm.global, "module", moduleHandle);
    vm.setProp(vm.global, "exports", exportsHandle);

    moduleHandle.dispose();
    exportsHandle.dispose();

    // Host fetch bridge. Provider requests are performed
    // outside QuickJS and returned as JSON strings.

    fetchFunction = vm.newFunction(
      "__hostFetch",
      (urlHandle, headersHandle) => {
        const url = vm.getString(urlHandle);
        const headersText = vm.getString(headersHandle);

        const pending = vm.newPromise();

        const promise = pending.handle;

        requestUrl(
          url,
          JSON.parse(headersText || "{}")
        )
          .then(result => {
            const payload = JSON.stringify({
              status: result.status,
              type: result.type,
              body: result.body.toString("utf8")
            });

            pending.resolve(vm.newString(payload));

            vm.runtime.executePendingJobs();
          })
          .catch(error => {
            pending.reject(
              vm.newString(error.message || "Fetch failed")
            );

            vm.runtime.executePendingJobs();
          });

        return promise;
      }
    );

    vm.setProp(vm.global, "__hostFetch", fetchFunction);
    fetchFunction.dispose();
    fetchFunction = null;

    // Provide fetch and a minimal Response-compatible object.
    // Timers, Node APIs, filesystem access and Node require
    // are deliberately not exposed to provider code.

    const bootstrap = `
      globalThis.fetch = function(url, options) {
        options = options || {};

        if (options.method && options.method !== "GET") {
          return Promise.reject(new Error("Only GET requests are supported"));
        }

        const headers = options.headers || {};

        return __hostFetch(
          String(url),
          JSON.stringify(headers)
        ).then(function(raw) {
          const data = JSON.parse(raw);

          return {
            ok: data.status >= 200 && data.status < 300,
            status: data.status,
            headers: {
              get: function(name) {
                return name.toLowerCase() === "content-type"
                  ? data.type
                  : null;
              }
            },
            json: function() {
              return Promise.resolve(JSON.parse(data.body));
            },
            text: function() {
              return Promise.resolve(data.body);
            }
          };
        });
      };
    `;

    const bootResult = vm.evalCode(bootstrap);

    vm.unwrapResult(bootResult).dispose();

    const wrappedSource = `
      "use strict";
      ${source}
    `;

    const sourceResult = vm.evalCode(wrappedSource);

    vm.unwrapResult(sourceResult).dispose();

    const callResult = vm.evalCode(`
      (function() {
        const exported = module.exports;

        if (!exported || typeof exported.getStreams !== "function") {
          throw new Error("Provider does not export getStreams");
        }

        return exported.getStreams(
          ${JSON.stringify(String(tmdbId))},
          ${JSON.stringify(String(mediaType))}
        );
      })()
    `);

    const callHandle = vm.unwrapResult(callResult);

    promiseHandle = callHandle;

    const nativePromise = vm.resolvePromise(promiseHandle);

    const pump = setInterval(() => {
      if (vm.alive) {
        vm.runtime.executePendingJobs();
      }
    }, 10);

    let settled;

    try {
      settled = await Promise.race([
        nativePromise,
        new Promise((_, reject) =>
          setTimeout(
            () => reject(new Error("Provider timed out")),
            PROVIDER_TIMEOUT
          )
        )
      ]);
    } finally {
      clearInterval(pump);
    }

    const resultHandle = vm.unwrapResult(settled);
    const result = vm.dump(resultHandle);

    resultHandle.dispose();

    if (!Array.isArray(result)) {
      return [];
    }

    return result
      .filter(item =>
        item &&
        typeof item.url === "string" &&
        /^https?:\/\//i.test(item.url)
      )
      .map(item => ({
        name: String(item.name || item.title || "Eclipsia"),
        title: String(item.title || item.name || "Eclipsia stream"),
        url: item.url,
        quality: item.quality || "Auto",
        headers:
          item.headers && typeof item.headers === "object"
            ? item.headers
            : {}
      }));
  } finally {
    if (promiseHandle && promiseHandle.alive) {
      promiseHandle.dispose();
    }

    if (fetchFunction && fetchFunction.alive) {
      fetchFunction.dispose();
    }

    vm.dispose();
  }
}

// --------------------------------------------------
// HTTP response helpers
// --------------------------------------------------

function sendJson(res, code, body, cors) {
  res.writeHead(code, {
    ...cors,
    "Content-Type": "application/json",
    "Cache-Control": "no-store"
  });

  res.end(JSON.stringify(body));
}

// --------------------------------------------------
// Main server
// --------------------------------------------------

http.createServer(async (req, res) => {
  const origin = req.headers.origin || "";
  const okOrigin = ORIGINS.includes(origin);

  const cors = {
    Vary: "Origin"
  };

  if (okOrigin) {
    cors["Access-Control-Allow-Origin"] = origin;
    cors["Access-Control-Allow-Headers"] = "x-lumo-key,content-type";
    cors["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS";
    cors["Access-Control-Max-Age"] = "86400";
  }

  if (req.method === "OPTIONS") {
    res.writeHead(okOrigin ? 204 : 403, cors);
    return res.end();
  }

  const u = new URL(req.url, "http://localhost");

  if (u.pathname === "/") {
    res.writeHead(200, {
      "Content-Type": "text/plain"
    });

    return res.end("Lumo Proxy is running.");
  }

  if (u.pathname === "/health") {
    return sendJson(
      res,
      200,
      {
        ok: true,
        ready: KEY.length >= 16 && ORIGINS.length > 0,
        quickjs: Boolean(quickJSModule)
      },
      cors
    );
  }

  // All protected endpoints require the configured Lumo origin
  // and the same proxy key.

  const protectedPaths = [
    "/fetch",
    "/eclipsia/manifest",
    "/eclipsia/providers",
    "/eclipsia/streams"
  ];

  if (protectedPaths.includes(u.pathname)) {
    if (!okOrigin) {
      return sendJson(
        res,
        403,
        { error: "origin not allowed" },
        cors
      );
    }

    if (!keyOk(req.headers["x-lumo-key"] || "")) {
      return sendJson(
        res,
        401,
        { error: "bad key" },
        cors
      );
    }

    const ip = String(
      req.headers["x-forwarded-for"] ||
      req.socket.remoteAddress ||
      ""
    ).split(",")[0].trim();

    if (limited(ip)) {
      return sendJson(
        res,
        429,
        { error: "slow down" },
        cors
      );
    }
  }

  // Existing protected Stremio/CORS proxy endpoint.

  if (u.pathname === "/fetch") {
    if (req.method !== "GET") {
      return sendJson(res, 405, { error: "GET only" }, cors);
    }

    try {
      const result = await get(
        u.searchParams.get("u") || ""
      );

      res.writeHead(result.status, {
        ...cors,
        "Content-Type": result.type,
        "Cache-Control": "no-store"
      });

      return res.end(result.body);
    } catch {
      return sendJson(
        res,
        502,
        { error: "upstream failed" },
        cors
      );
    }
  }

  // Eclipsia manifest endpoint.

  if (u.pathname === "/eclipsia/manifest") {
    if (req.method !== "GET") {
      return sendJson(res, 405, { error: "GET only" }, cors);
    }

    try {
      const manifest = await getManifest(
        u.searchParams.get("refresh") === "1"
      );

      return sendJson(
        res,
        200,
        {
          name: manifest.name,
          version: manifest.version,
          scrapers: manifest.scrapers
            .filter(p => p.enabled === true)
            .map(p => ({
              id: p.id,
              name: p.name,
              description: p.description,
              version: p.version,
              supportedTypes: p.supportedTypes || [],
              formats: p.formats || [],
              contentLanguage: p.contentLanguage || [],
              hasSettings: Boolean(p.hasSettings)
            }))
        },
        cors
      );
    } catch (error) {
      return sendJson(
        res,
        502,
        { error: "Could not load Eclipsia manifest" },
        cors
      );
    }
  }

  // Eclipsia provider list endpoint.

  if (u.pathname === "/eclipsia/providers") {
    if (req.method !== "GET") {
      return sendJson(res, 405, { error: "GET only" }, cors);
    }

    try {
      const manifest = await getManifest();

      const providers = manifest.scrapers
        .filter(p => p.enabled === true)
        .map(p => ({
          id: p.id,
          name: p.name,
          description: p.description,
          supportedTypes: p.supportedTypes || [],
          formats: p.formats || [],
          contentLanguage: p.contentLanguage || []
        }));

      return sendJson(
        res,
        200,
        {
          count: providers.length,
          providers
        },
        cors
      );
    } catch {
      return sendJson(
        res,
        502,
        { error: "Could not load providers" },
        cors
      );
    }
  }

  // Eclipsia stream execution endpoint.
  // First compatibility target: Brellor.

  if (u.pathname === "/eclipsia/streams") {
    if (req.method !== "GET") {
      return sendJson(res, 405, { error: "GET only" }, cors);
    }

    const providerId = u.searchParams.get("provider") || "";
    const tmdbId = u.searchParams.get("tmdbId") || "";
    const mediaType = u.searchParams.get("type") || "movie";

    if (!tmdbId || !/^\d+$/.test(tmdbId)) {
      return sendJson(
        res,
        400,
        { error: "A numeric TMDB ID is required" },
        cors
      );
    }

    if (!["movie", "tv", "series"].includes(mediaType)) {
      return sendJson(
        res,
        400,
        { error: "Unsupported media type" },
        cors
      );
    }

    if (providerId !== "brellor") {
      return sendJson(
        res,
        501,
        {
          error: "This provider is not enabled for execution yet",
          provider: providerId
        },
        cors
      );
    }

    try {
      const provider = await getProvider(providerId);

      const streams = await executeProvider(
        provider.source,
        tmdbId,
        mediaType
      );

      return sendJson(
        res,
        200,
        {
          provider: provider.details.name,
          providerId,
          count: streams.length,
          streams
        },
        cors
      );
    } catch (error) {
      return sendJson(
        res,
        502,
        {
          error: "Provider execution failed",
          provider: providerId
        },
        cors
      );
    }
  }

  return sendJson(
    res,
    404,
    { error: "not found" },
    cors
  );

}).listen(PORT, () => {
  console.log(
    `Lumo Proxy listening on ${PORT}; ` +
    `key ${KEY ? "set" : "MISSING"}; ` +
    `origins ${ORIGINS.length}`
  );
});
