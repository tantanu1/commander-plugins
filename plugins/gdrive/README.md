# Google Drive plugin

Your Google Drive as a drive: `gdrive://<account>/path`, over the Google Drive API v3. Sign in
with your Google account in the browser. F3 / F5 / F6 / F7 / F8 work as on disk; deletes go to
the Drive trash.

Each signed-in account (its e-mail address) is a folder with:

- `My Drive`: your own files.
- `Shared with me`: what others shared with you.
- `Shared drives`: one folder per shared drive you are a member of.

## One-time setup: your own Google OAuth client

Google sign-in needs an OAuth client. It is free; Commander ships none.

1. https://console.cloud.google.com > create (or pick) a project.
2. **APIs & Services > Library**: search **Google Drive API** > **Enable**.
3. **APIs & Services > OAuth consent screen** (Google Auth Platform): User type **External**,
   app name `Commander` (anything), your e-mail as support and developer contact. Under
   **Audience** (or *Test users*) add your own Google account(s) as **test users**: while the
   app is in "Testing", only test users can sign in. No verification needed for that.
4. **APIs & Services > Credentials > Create credentials > OAuth client ID**: Application type
   **Desktop app**, any name. Google shows the **Client ID** and **Client secret** (also under
   the client's page later).
5. Commander: Options > Plugins > gdrive > **Settings**: paste *OAuth client ID* and
   *OAuth client secret*.

A desktop app's "secret" is not really secret (Google says so), but keep it to yourself anyway.
The plugin asks for the `https://www.googleapis.com/auth/drive` scope (full Drive access, needed
to browse everything) with offline access, so it can stay signed in. In "Testing" mode Google
expires refresh tokens after 7 days: sign in again then, or publish the app (Audience > Publish;
Google may then show an "unverified app" warning you can click through for your own client).

## Sign in

Open the `gdrive` drive (drive bar, Alt+F1 / Alt+F2) and enter `<Sign in>` (or right-click it >
*Sign in to Google Drive*). The browser opens Google's sign-in page (redirect to
`http://127.0.0.1:<random port>`); after it says "Signed in", go back (Backspace): the account
is a folder. Add as many accounts as you like. F8 on an account folder signs it out (only forgets
the sign-in; nothing on Drive is deleted).

## Where things are kept

- `gdrive.toml` (next to Commander's `config.toml`): client ID + secret.
- `gdrive.tokens.toml` (same folder): one refresh token per account. Secret: owner-only file on
  Linux/macOS (0600); on Windows it sits in your own `%APPDATA%\commander`. Delete it to sign
  out everywhere. `COMMANDER_GDRIVE_TOKENS` / `COMMANDER_GDRIVE_CONFIG` override the paths.

## How Drive maps to folders

- **Same names**: Drive allows several items with one name in a folder. The oldest keeps its
  name; the others show as `name {fileId}.ext` (e.g. `report {1AbC...}.pdf`) so each one can be
  opened, copied, renamed or deleted on its own.
- **Names with `/`, `\` or `:`** (Drive allows them): shown with `_` instead, plus the
  `{fileId}`.
- **Google Docs, Sheets, Slides, Drawings, Forms...** have no file content of their own. They
  show as small link files, `Report.gdoc.url`, `Budget.gsheet.url`, `Deck.gslides.url`, ...: a
  Windows internet shortcut that opens the document in the browser (copy one out and
  double-click it). Copying one inside Drive (F5) makes a real copy of the document; renaming
  keeps the suffix off the Drive name (a new name must keep it: `New.gdoc.url`). They are not exported to docx/xlsx: Commander needs a
  file's exact size before it copies it, which an export only has after downloading it.
- **Shortcuts**: to a folder = a folder link (opened, never copied through; F8 deletes the
  shortcut, not the folder; its target may be in any drive); to a file = a `.url` link file.
- Writes never replace a Google Doc (refused).

## Behaviour

- Listing: 1000 items per request (`nextPageToken`), oldest first; sizes and modified times.
  Paths are found one name at a time; everything listed or found is remembered, so working in a
  folder after listing it needs no lookups.
- Reads: ranged (`Range: bytes=n-`); a broken download resumes at the byte it stopped (5 tries).
- Writes: files up to 5 MiB in one request; bigger ones through a resumable upload in 8 MiB
  chunks (a cancelled or failed copy cancels the upload, nothing is left). Existing targets fail
  unless you chose to overwrite; an overwrite keeps the file's id, sharing and history (the old
  content becomes a revision).
- F7 in `Shared drives` creates a shared drive (if your account may); F6 there renames one.
  Deleting a shared drive: drive.google.com.
- F6 inside one account = a Drive move (name + parent); between accounts, copy instead. F5
  inside one account copies files on the server.
- Properties dialog: Drive type, owners, sharing, link, MD5 and id.
- Throttling: 429, 5xx and 403 `rateLimitExceeded` / `userRateLimitExceeded` wait
  `Retry-After` (else 1, 2, 4, 8 s), 5 tries; network errors the same. New items get their id
  up front, so a retried create never makes a second one; an upload chunk resends only what
  Drive does not have. A refused access token is
  refreshed once; a refused refresh token shows "signed out or expired: open <Sign in>".

## Tests

`cargo test -p commander_gdrive`: a fake Drive API + token endpoint (paging, duplicates, Google
Docs, shortcuts, shared drives, uploads, ranged resume, moves, copies, token refresh, rate
limits) and a real loopback sign-in with a fake browser. No network.
