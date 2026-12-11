// Local fixture site for manual testing and the Playwright E2E tests:
//   http://127.0.0.1:8901/login.html      classic login form
//   http://127.0.0.1:8901/signup.html     signup (new-password)
//   http://127.0.0.1:8901/multistep.html  email first, then password
//   http://127.0.0.1:8901/change.html     password change (current + new)
//   http://127.0.0.1:8901/clickjack.html   opacity-0 overlay attack fixture
//   http://127.0.0.1:8901/iframe-host.html  hosts a cross-origin iframe form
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
