---
"@openlv/core": minor
"@openlv/signaling": minor
"@openlv/session": minor
"@openlv/provider": minor
"@openlv/connector": minor
---

Resume a saved pairing with `createSession` using `session.getHandshakeParameters().pairing` and the saved transport configuration. Provider Auto reconnect controls saved-pairing Resume. Enable `restart: true` on both peers to recover a failed transport inside the live session over reachable signaling.
