# BULWARK browser controller (Playwright sidecar)

The `browser` agent tool drives a headless Chromium via this Node.js
controller. The controller lives inside the Kali sandbox at
`/opt/bulwark-browser/` (installed by `docker/Dockerfile.kali`); the
Python wrapper at `src/hellhound/agent/tools.py:_dispatch_browser`
calls it via:

```
node /opt/bulwark-browser/controller.js < /tmp/hellhound/browser/cmd-<id>.json
```

The command JSON is uploaded into the sandbox by `Sandbox.upload_text`.

## Protocol

Stdin: one JSON object per invocation (see `controller.js` docstring
for the full op schema).

Stdout: one JSON object on the LAST non-blank line. Earlier lines may
be Playwright / Chromium debug spam — the Python wrapper picks the
last line.

Exit code: 0 on success, non-zero on failure (with `{"ok": false,
"error": "..."}` on stdout).

## Operations

| op              | required args                                              | returns                                                                |
|-----------------|------------------------------------------------------------|------------------------------------------------------------------------|
| `navigate`      | `url`                                                      | `status`, `html` (≤64KB), `cookies`, `console_log`, `network_log`      |
| `screenshot`    | `url`                                                      | `png_base64`, logs                                                     |
| `evaluate`      | `url`, `script`                                            | `result` (JSON-serialised), logs                                       |
| `intercept_xhr` | `url`, `pattern`                                           | `intercepted` (method+url+headers+body for each matched request), logs |
| `fill_login`    | `url`, `selector_user`, `selector_pass`, `username`, `password` | `final_url`, `cookies`, `session_storage`, `html`, logs           |
| `dom_xss_probe` | `url`, `param`, `payload`                                  | `fired` (bool), `fired_token`, logs                                    |

All ops accept optional `session` (default `default`) — cookies +
localStorage persist per-session via a Chromium `--user-data-dir` at
`/tmp/hellhound/browser/<session>/`.

## Local dev

To iterate on the controller without rebuilding the Kali image:

```sh
cd docker/browser
npm install
npx playwright install chromium
echo '{"op":"navigate","url":"https://example.com"}' | node controller.js
```

## Integration testing (manual)

The Python wrapper has full unit-test coverage via mocks
(`tests/test_tool_browser.py`). End-to-end validation against a real
Chromium requires the Kali image:

```sh
docker build -f docker/Dockerfile.kali -t hellhound/kali:latest docker/
docker run --rm -it hellhound/kali:latest /bin/bash
# inside the container:
echo '{"op":"navigate","url":"https://example.com"}' \
    | node /opt/bulwark-browser/controller.js
```

Expected: a single JSON line on stdout with `"ok": true`, `"status":
200`, the rendered HTML excerpt, and the cookies / console / network
logs.
