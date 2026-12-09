# Blind XXE evidence (WebGoat)

WebGoat 8 `BlindSendFileAssignment` at `POST /WebGoat/xxe/blind` resolves an
external parameter entity and fetches the DTD from the harness listener. The
request arrives from `Java/25.0.4.1`, so this is server-side entity resolution,
not a browser or proxy artifact.

Reproduce:

```bash
# 1. Start WebGoat with a host gateway so it can reach the listener.
docker run -d --name webgoat-lab -p 8080:8080 \
  --add-host=host.docker.internal:host-gateway webgoat/webgoat:latest

# 2. Register/login, then run the harness with the local listener.
python3 harness.py -t http://127.0.0.1:8080/WebGoat/xxe/blind \
  --scope wg-scope.yaml --modules injection \
  --oob-local --oob-local-port 8888 \
  --oob-local-url http://host.docker.internal:8888 \
  --module-timeout 240
```

`observed-callback.json` is the captured interaction. `payload.xml` and
`reproduce.sh` are the manual equivalent; replace `TOKEN` with the listener
token and provide the authenticated cookie through `WEBGOAT_COOKIE`.
