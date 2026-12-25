"""Settings every test shares."""

import socketserver

# shutdown() returns at the serving loop's next poll, half a second by default, and nearly every
# console and fake-service test shuts a server down.
socketserver.BaseServer.serve_forever.__defaults__ = (0.01,)
