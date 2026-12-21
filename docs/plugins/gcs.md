# Google Cloud Storage

Browse Google Cloud Storage buckets like a folder: `gs://`. Also shows a `gs` drive in the drive
bar and Alt+F1/F2. Uses the s3 plugin's library (installed with it): GCS is reached through its
S3-compatible XML API (`https://storage.googleapis.com`) with an HMAC key, and everything works
as in the s3 plugin.

## How to use

- Open the `gs` drive (drive bar, Alt+F1 / Alt+F2): it lists `<New connection>` and your saved
  connections; a connection lists its buckets. Or type `gs://<connection>/<bucket>/folder` (or
  `gs://<bucket>/folder`: the connections are tried until one can list the bucket).
- `<New connection>`: enter a name, the HMAC access key and its secret. Save opens it.
- F3 view, F5 copy, F6 move / rename, F7 new folder, F8 delete work as on disk. Deletes are
  permanent (no recycle bin). F4 edits a file: every save in the editor is uploaded.
- Big objects download in parallel ranged chunks, big files upload as parallel multipart parts,
  many files copy at once (Options > Plugins > gcs > Settings).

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

- HMAC keys only: no service-account JSON key / gcloud sign-in.
- Credentials are read once per connection: restart Commander after changing the files by hand.
- Folders are key prefixes: an empty folder exists only while it holds a marker object.
- F6 between two connections is not supported: copy instead.
