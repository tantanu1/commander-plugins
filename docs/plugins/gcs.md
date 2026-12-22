# Google Cloud Storage

Browse Google Cloud Storage buckets like a folder: `gs://`. Also shows a `gs` drive in the drive
bar and Alt+F1/F2. Uses the s3 plugin's library (installed with it): GCS is reached through its
XML API (`https://storage.googleapis.com`) with your Google account (the one of
`gcloud auth login`) or an HMAC key, and everything works as in the s3 plugin.

## How to use

- Open the `gs` drive (drive bar, Alt+F1 / Alt+F2): it lists `<New connection>` and your saved
  connections; a connection lists its buckets. Or type `gs://<connection>/<bucket>/folder` (or
  `gs://<bucket>/folder`: the connections are tried until one can list the bucket).
- `<New connection>`: enter a name and pick the sign-in: **Google account (gcloud auth login)**
  (the default; optional account, project id and bucket) or **HMAC key** (access key + secret,
  optional bucket). Save opens it (its bucket, when set).
- F8 / Del on a connection in the list deletes that saved connection (after a confirm): only
  its lines in Commander's `gcs` files go, never a bucket or a file.
- F3 view, F5 copy, F6 move / rename, F7 new folder, F8 delete work as on disk. Deletes are
  permanent (no recycle bin). F4 edits a file: every save in the editor is uploaded.
- Big objects download in parallel ranged chunks, big files upload as parallel multipart parts,
  many files copy at once (Options > Plugins > gcs > Settings).

## What to fill (Google account)

If `gcloud auth login` and `gcloud storage ls gs://<bucket>` work in your terminal:

| Field | Fill in |
|---|---|
| Name | anything, e.g. `work` |
| Authentication | **Google account (gcloud auth login)** |
| Account | blank (gcloud's active account), or one email of `gcloud auth list` |
| Project ID | blank, unless you want the list of all buckets of a project (needs `storage.buckets.list` there) |
| Bucket | your bucket, e.g. `my-bucket` (no `gs://`); several: `a, b` |

Save opens `gs://work/my-bucket`. With access to some buckets only (no project, or
`gcloud config get-value project` says `(unset)`), the connection lists just its Bucket(s);
without a Bucket it says to fill one in. Any bucket can also be typed: `gs://work/<bucket>`.

## Setup: Google account (no keys)

For organizations that do not allow access keys. Install the
[Google Cloud SDK](https://cloud.google.com/sdk/docs/install) and run once in a terminal:

```sh
gcloud auth login
gcloud config set project <project-id>   # optional: the project whose buckets gs://<connection> lists
```

gcloud is found on PATH, in the SDK's usual places (Homebrew `/opt/homebrew/bin`, its
Caskroom, `~/google-cloud-sdk`, `CLOUDSDK_ROOT_DIR`, snap, `%LOCALAPPDATA%\Google\Cloud SDK`,
Program Files), else (macOS / Linux) by asking your login shell once (`command -v gcloud`, with
its `CLOUDSDK_PYTHON`), so Commander started from Finder / the Dock finds it too.

Commander runs `gcloud auth print-access-token` (no window, no shell) when it needs a token and
keeps it in memory only (never on disk), renewing it before it expires. Fields of the
connection: **Account** (optional: `gcloud --account`, for several logged-in accounts) and
**Project ID** (optional: to list all buckets; empty = gcloud's project) and **Bucket**
(optional: your bucket(s), listed when the account may not list buckets). Without either you
can still open `gs://<connection>/<bucket>` directly. When gcloud is not installed,
application default credentials of a user login (`gcloud auth application-default login`,
`application_default_credentials.json`) are used. When the sign-in expires, the panel says so:
run `gcloud auth login` again and press Retry.

```ini
# gcs/config
[profile work]
region = auto
endpoint_url = https://storage.googleapis.com
s3 =
    addressing_style = path
auth = gcloud
account = me@example.com
project = my-project
bucket = my-bucket
```

## Setup: an HMAC key

Google Cloud console > Cloud Storage > Settings > **Interoperability**: create a key for a
service account (or your user account) that can use the buckets. The access key starts with
`GOOG1`. Bucket listing shows the buckets of the key's project.

Connections are saved next to Commander's `config.toml` in `gcs/config` + `gcs/credentials`
(Windows `%APPDATA%\commander\gcs`; macOS `~/Library/Application Support/commander/gcs`, or
`~/.config/commander/gcs` if that older folder exists; Linux `~/.config/commander/gcs`; env
`COMMANDER_GCS_DIR` overrides), in the AWS file format, never in `~/.aws`:

```ini
# gcs/config
[profile work]
region = auto
endpoint_url = https://storage.googleapis.com
s3 =
    addressing_style = path

# gcs/credentials
[work]
aws_access_key_id = GOOG1...
aws_secret_access_key = ...
```

## Settings

`gcs.toml` (Options > Plugins > gcs > **Settings**; env `COMMANDER_GCS_CONFIG` overrides): the
same keys as the s3 plugin's `s3.toml` (files at once, parallel requests and chunk size per
download, parallel parts and part size per upload, timeouts, retries, list page size).

## Limitations

- No service-account JSON key files (use `gcloud auth login`, or an HMAC key).
- Credentials are read once per connection: restart Commander after changing the files by hand.
- Folders are key prefixes: an empty folder exists only while it holds a marker object.
- F6 between two connections is not supported: copy instead.
