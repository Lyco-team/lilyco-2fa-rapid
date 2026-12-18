import { test } from "node:test";
import assert from "node:assert/strict";
import { SignJWT, generateKeyPair } from "jose";
import { identity } from "./access.mjs";

test("Access requires a valid team, signature, expiration, audience and subject", async () => {
  const env = { ACCESS_TEAM: "rapid-test", ACCESS_AUD: "application" };
  const issuer = "https://rapid-test.cloudflareaccess.com";
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const keys = (url) => {
    assert.equal(url.href, issuer + "/cdn-cgi/access/certs");
    return publicKey;
  };
  async function check(payload, signingKey = privateKey) {
    const jwt = await new SignJWT({
      iss: issuer,
      aud: "application",
      sub: "123",
      exp: Math.floor(Date.now() / 1000) + 60,
      ...payload,
    })
      .setIssuedAt()
      .setProtectedHeader({ alg: "RS256" })
      .sign(signingKey);
    return identity(
      new Request("https://example.org", {
        headers: { "cf-access-jwt-assertion": jwt },
      }),
      env,
      keys,
    );
  }
  assert.equal(
    await identity(new Request("https://example.org"), env, keys),
    null,
  );
  assert.equal(await check({}), issuer + "/123");
  for (const payload of [
    { iss: "https://example.org" },
    { aud: "wrong" },
    { exp: 0 },
    { sub: "" },
  ])
    assert.equal(await check(payload), null);
  assert.equal(
    await check({}, (await generateKeyPair("RS256")).privateKey),
    null,
  );
});
