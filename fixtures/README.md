# Fixtures

`valid/*.spec-example.b64` are the base64 header values printed in the
official x402 HTTP transport spec (`specs/transports-v2/http.md`, upstream
revision `911709c`, Apache-2.0). They are used as regression vectors: our
decoder must read what the spec itself shows.

Everything else under `fixtures/` is written for this project.
