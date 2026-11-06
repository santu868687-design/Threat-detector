# Deploying AI PhishGuard on Render

The repository includes a Render Blueprint for a free Python web service and a
free PostgreSQL database. The web service uses Gunicorn, loads the release
models shipped with the repository, and checks the active model artifacts during
the build.

1. Push the prepared repository to a Git provider supported by Render.
2. In Render, create a Blueprint and select the repository and branch. Review
   the two free resources from render.yaml before applying it.
3. Wait for the deployment and open its assigned HTTPS URL. Check /healthz,
   register a demo account, and run one scan. A hosted account starts with
   its own history and pairing tokens.
4. Open the extension popup and copy its pairing ID. Generate a token for that
   ID in the hosted dashboard, then pair with the HTTPS origin and the token.

Render supplies the public hostname, port, private database connection string,
and a generated Flask secret. Leave the database allowlist empty to restrict
it to Render's internal network. Local development continues to use SQLite
and the loopback startup command.

After 15 minutes without traffic, a free service can spin down. The next visit
may take about a minute. The extension retries transient failures for up to
90 seconds per hosted API request. It refreshes the hosted protection profile
during use, including on the next scan after the one-minute cache expires.
There is no hosted idle polling. A server timeout leaves the tab unclassified.
The browser may begin loading a page before the hosted verdict arrives.

The PostgreSQL database keeps accounts and history across web service restarts.
Render's free database expires after 30 days. If you replace the database,
rotate PHISHGUARD_SECRET_KEY and pair extensions again. The existing local
SQLite database and local pairing tokens stay on the original machine.

Hosted extension scans send URL text, including query strings, to the configured
server. The server stores scan results in the paired account's history. Use
the local mode when you want this data to stay on your computer.

Official references

- [Render free service and database limits](https://render.com/docs/free)
- [Render Blueprint reference](https://render.com/docs/blueprint-spec)
