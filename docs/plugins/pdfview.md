# PDF viewer

Shows the pages of PDF files in the **Lister (F3)** and the **quick view (Ctrl+Q)**. Pages are
drawn by hayro, a PDF renderer written in Rust that is compiled into the plugin: nothing else
to install. Windows, Linux and macOS, Commander 0.0.56 or newer.

## Controls

| | |
|---|---|
| Next / previous page | **PgDn / PgUp**, **Right / Left**, **Ctrl+Right/Down / Ctrl+Left/Up**, or the `>` / `<` buttons |
| First / last page | **Home / End**, or `\|<` / `>\|` |
| Fit width / fit page | the buttons, or **F** (switches between them) |
| Zoom | **+ / -**, the buttons (the percent is shown between them), or pinch on the touchpad / **Ctrl+mouse wheel** over the page (zooms around the pointer; also in the quick view) |
| Scroll a zoomed page | mouse wheel, scroll bars |

The page counter ("Page 3 / 12") is in the toolbar. Keys work in the Lister; in the quick
view the file panel keeps the keyboard (cursor keys go to the next file), so use the buttons.
In the Lister, **4** is this page view; **5** shows Commander's built-in text preview of the
PDF, **1-3** the raw bytes.

## Limits

- Encrypted (password-protected) PDFs are not supported: the view says so.
- A few rarely used PDF features (blend modes, knockout groups) may look slightly different.
- Local files only: a PDF inside an archive or on a plugin drive opens in the built-in views.
- No text selection yet (key 5 shows the document's text).

## Licenses

The plugin is MIT. hayro is Apache-2.0 OR MIT; the fonts and CJK character maps compiled into
it are BSD-licensed (NOTICE.txt in the plugin folder).
