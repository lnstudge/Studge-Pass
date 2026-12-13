// Local fixture site for manual testing and the Playwright E2E tests:
//   http://127.0.0.1:8901/login.html      classic login form
//   http://127.0.0.1:8901/signup.html     signup (new-password)
//   http://127.0.0.1:8901/multistep.html  email first, then password
//   http://127.0.0.1:8901/change.html     password change (current + new)
//   http://127.0.0.1:8901/clickjack.html   opacity-0 overlay attack fixture
//   http://127.0.0.1:8901/iframe-host.html  hosts a cross-origin iframe form
//   http://127.0.0.1:8903/rp.html          WebAuthn test relying party
//                                         (@simplewebauthn/server, rpId 127.0.0.1)
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.FIXTURE_PORT || 8901);
const port2 = port + 1; // second origin for the cross-origin iframe fixture

function handler(req, res) {
  const url = new URL(req.url || "/", "http://localhost");
  const file = join(here, "..", "fixtures", url.pathname === "/" ? "login.html" : url.pathname);
  try {
    const body = readFileSync(file);
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end("not found");
  }
}

createServer(handler).listen(port, "127.0.0.1", () => {
  console.log(`fixtures at http://127.0.0.1:${port}/`);
});
createServer(handler).listen(port2, "127.0.0.1", () => {
  console.log(`second origin (iframe) at http://127.0.0.1:${port2}/`);
});

// ----- WebAuthn test relying party on port+2 (127.0.0.1:8903) -----
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";

const RP_PORT = port + 2;
const RP_ID = "127.0.0.1";
const RP_ORIGIN = `http://127.0.0.1:${RP_PORT}`;
const challenges = new Map(); // username -> challenge
const creds = new Map(); // username -> { credentialID, credentialPublicKey, counter, transports }

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => {
      try { resolve(JSON.parse(data || "{}")); } catch { resolve({}); }
    });
  });
}

process.on("unhandledRejection", () => {
  // Static message only: never log the error text/stack (CodeQL
  // js/stack-trace-exposure; this is a local test fixture).
  console.error("rp unhandledRejection");
});

const rp = createServer(async (req, res) => {
 try {
  const url = new URL(req.url || "/", RP_ORIGIN);
  const json = (obj, code = 200) => {
    res.writeHead(code, { "content-type": "application/json" });
    res.end(JSON.stringify(obj));
  };
  if (url.pathname === "/rp/register/options" && req.method === "POST") {
    const { username } = await readBody(req);
    const options = await generateRegistrationOptions({
      rpName: "Studge Test RP",
      rpID: RP_ID,
      userName: username,
      attestationType: "none",
      authenticatorSelection: { residentKey: "required", userVerification: "discouraged" },
    });
    challenges.set(username, options.challenge);
    return json(options);
  }
  if (url.pathname === "/rp/register/verify" && req.method === "POST") {
    const { username, response } = await readBody(req);
    try {
      const verification = await verifyRegistrationResponse({
        response,
        expectedChallenge: challenges.get(username),
        expectedOrigin: RP_ORIGIN,
        expectedRPID: RP_ID,
        requireUserVerification: false, // software authenticator: UP only
      });
      if (verification.verified) {
        const { credential } = verification.registrationInfo;
        creds.set(username, credential);
      }
      return json({ verified: verification.verified });
    } catch (e) {
      return json({ verified: false, error: "verification failed" }, 400);
    }
  }
  if (url.pathname === "/rp/login/options" && req.method === "POST") {
    const { username } = await readBody(req);
    const stored = creds.get(username);
    const options = await generateAuthenticationOptions({
      rpID: RP_ID,
      userVerification: "discouraged",
      allowCredentials: stored ? [{ id: stored.id, transports: stored.transports }] : [],
    });
    challenges.set(username, options.challenge);
    return json(options);
  }
  if (url.pathname === "/rp/login/verify" && req.method === "POST") {
    const { username, response } = await readBody(req);
    const stored = creds.get(username);
    if (!stored) return json({ verified: false, error: "no credential" }, 400);
    try {
      const verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge: challenges.get(username),
        expectedOrigin: RP_ORIGIN,
        expectedRPID: RP_ID,
        credential: stored,
        requireUserVerification: false, // software authenticator: UP only
      });
      if (verification.verified) {
        stored.counter = verification.authenticationInfo.newCounter;
      }
      return json({ verified: verification.verified });
    } catch (e) {
      return json({ verified: false, error: "verification failed" }, 400);
    }
  }
  // static files (rp.html)
  return handler(req, res);
 } catch {
  // Static body only: never echo the error text/stack into the response
  // (CodeQL js/stack-trace-exposure).
  res.writeHead(500, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "internal fixture error" }));
 }
});
rp.listen(RP_PORT, "127.0.0.1", () => {
  console.log(`WebAuthn test RP at ${RP_ORIGIN}/rp.html (rpId ${RP_ID})`);
});
