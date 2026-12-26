# Office viewer

Shows Excel, Word and PowerPoint files in the **Lister (F3)** and the **quick view (Ctrl+Q)**,
as pages. Viewing only. Written in Rust and compiled into the plugin: no Office, LibreOffice or
anything else to install. Windows, Linux and macOS, Commander 0.0.56 or newer.

| File | Shown as |
|---|---|
| Excel .xlsx, .xlsm | each sheet as pages of 50 rows with column letters, row numbers and grid lines; wide sheets continue on the next pages. The page title names the sheet and the rows / columns shown. |
| Word .docx, .docm | the text flowed onto pages of the document's size: headings, bold, italic, underline, sizes, colors, alignment, bulleted and numbered lists, tables, pictures and charts, with headers and footers (page numbers filled in) |
| PowerPoint .pptx, .pptm, .ppsx | one page per slide: text boxes, shapes, pictures, groups, tables, charts and SmartArt where they are on the slide, in the theme's colors |

## Controls

The same as the PDF viewer: **PgDn / PgUp** (or **Right / Left**) next / previous page,
**Home / End** first / last, **F** fit width / fit page, **+ / -** zoom (also the toolbar
buttons, touchpad pinch or **Ctrl+mouse wheel**). In the quick view the file panel keeps the
keyboard, so use the buttons. In the Lister, **4** is this page view, **5** Commander's
built-in text preview.

## Limits

- Excel binary .xlsb, old binary formats (.xls, .doc, .ppt) and OpenDocument (.ods, .odt, .odp) are not supported.
- Excel: values only (dates as YYYY-MM-DD), no cell colors, fonts, merged cells or charts;
  long runs of empty rows / columns are skipped; at most 500,000 cells per workbook.
- Word: no footnotes, text boxes or floating pictures; even-page headers show the default one.
- Word lists: no restarts / level overrides or linked list styles (such items may show "•").
- PowerPoint: gradients show their first color; no rotation; uncommon shapes are drawn as
  their box; text takes its size from the slide (else 18 pt, titles 36 pt).
- Charts: column, bar, line, area, pie, doughnut and scatter, from the values saved in the
  file (no data labels, markers, axis titles or 3-D). SmartArt shows the picture PowerPoint
  saved with it, else its text as a list.
- Text uses a system font (Segoe UI / Arial / DejaVu Sans); characters it lacks (Chinese,
  Japanese, Korean, symbols, ...) come from the system's fonts for them (e.g. Microsoft YaHei,
  Noto Sans CJK, PingFang); boxes only if the system has none.
- Hebrew and other right-to-left text shows in reading order, in documents, slides and sheets.
  Not done: joining Arabic letters; right-to-left column order in PowerPoint tables; justified
  right-to-left text in PowerPoint (sits at the left); Word tab stops (a tab is four spaces);
  punctuation in runs Word does not mark right-to-left may sit on the other side than in Word.
- Local files only, at most 512 MiB; a damaged file shows an error instead of pages.

## Licenses

The plugin is MIT. It uses zip, quick-xml, ab_glyph, unicode-bidi and image (MIT / Apache-2.0).
Its fallback font, Ubuntu Light, is under the Ubuntu Font Licence (NOTICE.txt in the plugin folder).
