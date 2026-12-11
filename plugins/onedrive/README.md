# OneDrive plugin

Your OneDrive (personal, work or school) as a drive: `onedrive://<account>/path`, over Microsoft
Graph. F3 / F5 / F6 / F7 / F8 work as on disk; deletes go to the OneDrive recycle bin.

## OneDrive app installed? Nothing to set up

If the OneDrive desktop app is installed and signed in, `onedrive://` shows its synced folders
(`OneDrive`, `OneDrive - <Company>`, one per account) and works on them directly: no Azure app,
no client ID, no sign-in. The app syncs your changes; deletes go to your Recycle Bin and then the
OneDrive recycle bin. `<Sign in>` only appears when no such folder is found. F8 on an app folder is
refused (sign out in the OneDrive app). To add accounts the app does not have, do the Azure setup below,
then right-click an app folder > *Sign in to OneDrive*.

Found at: Windows `%OneDrive%` / `%OneDriveConsumer%` / `%OneDriveCommercial%` and
`%USERPROFILE%\OneDrive*`; macOS `~/Library/CloudStorage/OneDrive*`; Linux `~/OneDrive` when the
`onedrive` client's config folder (`~/.config/onedrive`) exists.

## No OneDrive app: one-time setup of your own Azure app

Microsoft sign-in needs an app registration. It is free and needs no secret.

1. https://entra.microsoft.com (or portal.azure.com) > **App registrations** > **New registration**.
   - Name: `Commander OneDrive` (anything).
   - Supported account types: **Accounts in any organizational directory and personal Microsoft
     accounts** (personal only: "Personal Microsoft accounts only", then set Tenant to `consumers`).
   - Redirect URI: platform **Public client/native (mobile & desktop)**, URI `http://localhost`
     (exactly that; the plugin adds a random port at sign-in, which Microsoft allows for localhost).
2. **API permissions** > Add > Microsoft Graph > **Delegated**: `Files.ReadWrite` and
   `offline_access` (`openid` / `profile` / `User.Read` may stay). No admin consent needed for
   personal accounts; a work tenant may require its admin to consent.
3. Copy **Application (client) ID** from the app's Overview page.
4. Commander: Options > Plugins > onedrive > **Settings** > *Application (client) ID*: paste it.
   *Tenant* stays `common` (personal + work/school) unless you want one kind only.

No client secret, no certificate: it is a public client (auth code + PKCE).

## Sign in

Open the `onedrive` drive (drive bar, Alt+F1 / Alt+F2) and enter `<Sign in>` (or right-click it >
*Sign in to OneDrive*). The browser opens Microsoft's sign-in page; after it says "Signed in", go
back (Backspace): the account is a folder. Add as many accounts as you like. F8 on an account
folder signs it out (only forgets the sign-in; nothing on OneDrive is deleted).

## Where things are kept

- `onedrive.toml` (next to Commander's `config.toml`): client ID + tenant (not secret).
- `onedrive.tokens.toml` (same folder): one refresh token per account. Secret: owner-only file
  on Linux/macOS (0600); on Windows it sits in your own `%APPDATA%\commander`. Delete it to
  sign out everywhere. `COMMANDER_ONEDRIVE_TOKENS` / `COMMANDER_ONEDRIVE_CONFIG` override the paths.

## Behaviour

- Listing: 1000 names per Graph page, sizes and modified times.
- Reads: the item's pre-authorized download URL, ranged (`Range: bytes=n-`); a broken stream
  resumes at the byte it stopped (5 tries).
- Writes: files up to 4 MiB in one PUT; bigger ones through an upload session in 10 MiB chunks
  (a cancelled or failed copy deletes the session, nothing is left). Unknown sizes are staged in
  a private temp file first. Existing targets fail unless you chose to overwrite.
- F6 inside one account = a Graph move (name + parent); between accounts copy instead.
- Throttling: 429 / 503 wait `Retry-After` (else 1, 2, 4, 8 s), 5 tries; 5xx and network errors
  the same. A refused access token is refreshed once; a refused refresh token = "signed out or
  expired: open <Sign in>".

## Tests

`cargo test -p commander_onedrive`: a fake Graph + token endpoint (paging, upload session
chunking, token refresh / rotation, 429 retry, ranged resume) and a real loopback sign-in with a
fake browser. No network.
