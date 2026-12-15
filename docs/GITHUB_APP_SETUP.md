# Connecting MicroGuard to GitHub

## 1. Make the API reachable

GitHub has to be able to reach `POST /webhooks/github`.

- On a server: run `docker compose up -d` and put HTTPS in front of it (Caddy, nginx or a cloud load balancer).
- On a laptop, for a demo: `microguard serve`, then a tunnel such as `cloudflared tunnel --url http://localhost:8000` or `ngrok http 8000`. Use the HTTPS URL it prints.

## 2. Create the GitHub App

GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App**.

| Field | Value |
|---|---|
| Name | anything unique, e.g. `microguard-<team>` |
| Homepage URL | your repository URL |
| Webhook URL | `https://<your-public-url>/webhooks/github` |
| Webhook secret | a long random string (`python -c "import secrets; print(secrets.token_hex(32))"`) |

**Repository permissions**

| Permission | Access | Why |
|---|---|---|
| Checks | Read and write | post the MicroGuard check |
| Contents | Read and write | read the PR's code; push the fix branch |
| Pull requests | Read and write | read changed files; open the fix PR |
| Metadata | Read | required by GitHub |

**Subscribe to events:** Pull request.

Create the App, note the **App ID**, then **Generate a private key** (downloads a `.pem` file).

## 3. Configure MicroGuard

In `.env`:

```
GITHUB_APP_ID=123456
GITHUB_PRIVATE_KEY_PATH=/run/secrets/github-app.pem
GITHUB_WEBHOOK_SECRET=<the secret from step 2>
MG_PUBLIC_URL=https://<your-public-url>
```

Put the `.pem` file where `GITHUB_PRIVATE_KEY_PATH` points (`./secrets/github-app.pem` is mounted at `/run/secrets` by `docker-compose.yml`). Never commit it.

Restart: `docker compose up -d`.

## 4. Install and try it

1. On the App's page, **Install App** → choose the demo repository.
2. Push `demo-app/` to that repository (with its `.microguard.yml`).
3. Open a pull request that changes `app.py`.
4. Within about a minute the PR shows a **MicroGuard** check:
   - failure (BLOCK) with a findings table, and
   - a second PR, `microguard/fix-<scan id>`, targeting the original PR's branch, containing the fix and the exploit tests.
5. The dashboard (`/`) shows the scan, the proof, the diff and the signed receipt.

## Quick test without an App

Set `GITHUB_TOKEN` to a fine-grained personal access token with the same four permissions on one repository. The webhook still needs `GITHUB_WEBHOOK_SECRET` (configure a repository webhook instead of an App).

## Make it a required check

Repository → Settings → Branches → branch protection rule for `main` → **Require status checks** → select **MicroGuard**. A BLOCK then stops the merge button.
