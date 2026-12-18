import { createRemoteJWKSet, jwtVerify } from "jose";

let cached;
export async function identity(request, env, resolveKeys = createRemoteJWKSet) {
  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  const { ACCESS_TEAM: team, ACCESS_AUD: audience } = env;
  if (!token || !team || !/^[a-z0-9-]+$/.test(team) || !audience) return null;
  const issuer = "https://" + team + ".cloudflareaccess.com";
  if (cached?.issuer !== issuer) {
    cached = {
      issuer,
      keys: resolveKeys(new URL(issuer + "/cdn-cgi/access/certs")),
    };
  }
  try {
    const { payload } = await jwtVerify(token, cached.keys, {
      algorithms: ["RS256"],
      issuer,
      audience,
      requiredClaims: ["exp", "sub", "iat"],
    });
    return typeof payload.sub === "string" && payload.sub
      ? issuer + "/" + payload.sub
      : null;
  } catch {
    return null;
  }
}
