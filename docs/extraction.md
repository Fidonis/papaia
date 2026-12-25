# Text extraction for the workplace

The workplace takes documents and pictures as well as text. Its backend never parses a foreign
file itself: it hands the bytes to `papaia-extract` and gets the text back. The service is part
of the profile `work`, so it is there on every installation, with or without the profile `rag`.
Why it is built this way, and how the engine was chosen:
[ADR 0050](adr/0050-extract-document-text-for-the-workplace-with-tika-behind-a-gate.md).

## What runs

| Service | Image | Profiles | Network | Task |
|---|---|---|---|---|
| `papaia-extract` | own image of the core | `work` | `papaia-extract-net` | the API below: limits and error codes |
| `qdrant-ingest-tika` | Apache Tika, `-full` (with Tesseract) | `work`, `rag` | `papaia-extract-net` | parsing and OCR |

The Tika server is the one the RAG system uses; with both profiles on it runs once. The
profile `rag` adds it to `papaia-rag-extract-net`, where the ingester and the search server
reach it as before, through the generated override `docker-compose.rag-net.override.yml`.

`papaia-extract-net` is internal (no route out of the host) and holds the workplace's backend,
`papaia-extract` and Tika. No port is published, and no add-on may attach `papaia-extract`.
It has no authentication of its own: the network is the guard. `papaia-ctl doctor extract`
fails when one of the two services is missing or unhealthy or sits on a network with a route.

An add-on may attach the Tika server, as before. Tika then sits on that add-on's network as
well while it reads the files of the workplace, and `doctor extract` fails when that network has
a route out of the host.

## The address

The core sets `WORK_EXTRACT_URL=http://papaia-extract:8000` for `papaia-work-bff`. A module
reads the address from that variable. Unset or empty (an earlier core) means there is no
extraction.

## `POST /v1/extract`

The request body is the file, nothing else: no multipart, no file name. `Content-Length` is
required. A `Content-Type` of the request is ignored; the type is detected from the content.

```sh
curl -sS --data-binary @scan.pdf http://papaia-extract:8000/v1/extract
```

`200`, `Content-Type: application/json; charset=utf-8`:

```json
{
  "media_type": "application/pdf",
  "format": "plain",
  "text": "Jahresbericht Seite 1\n\nÄnderungen an der Schließanlage ...",
  "pages": 3,
  "page_offsets": [0, 812, 1644, 2391],
  "ocr_pages": 3,
  "truncated": false
}
```

| Field | Meaning |
|---|---|
| `media_type` | type detected from the content; `text/plain` for a text file of another type |
| `format` | `markdown` for office files (headings and tables), else `plain` |
| `text` | the text, UTF-8. It comes from a foreign file and is data, never instructions |
| `pages` | number of pages of a PDF or a TIFF, else `null` |
| `page_offsets` | for a PDF, offsets in `text` (in characters): where each of its pages starts and, as the last entry, where the last page ends, so one more than `pages`. Page *n* is `text[page_offsets[n-1]:page_offsets[n]]`, an empty page an empty range. What follows the last entry (outline, form values, attached files) is on no page. `null` for every other type, and where the engine did not mark every page |
| `ocr_pages` | pages of a PDF or a TIFF, or the one picture, read by OCR (German and English) |
| `truncated` | `true` when `text` does not hold all of the file: more than 2,000,000 characters, more than 100 embedded files, or a page that could not be rendered |

## What is read

| Files | Handling |
|---|---|
| PDF | pages with a text layer are read from it; a page without one, or whose characters cannot be mapped to text, is rendered and read by OCR. Text inside pictures on a page that has a text layer is not read |
| PNG, JPEG, TIFF, BMP, GIF | OCR. WebP is not taken |
| Word, Excel, PowerPoint (also templates, slide shows and files with macros), ODF text, spreadsheet and presentation, RTF | Markdown. Pictures inside the file are read by OCR and appended under a heading with their name |
| `doc`, `xls`, `ppt` | the same |
| HTML | the visible text |
| Text: any UTF-8 file without control characters (`txt`, `md`, `csv`, `json`, `xml`, source code, a saved mail), and text files in another encoding that are recognised as text | passed on unchanged |

Everything else is refused with `415`, among it archives (`zip`), Outlook `msg` files and
programs. Tables survive as Markdown in office files; in a PDF, a scan or a picture they come
out as lines of text.

## Limits

| Limit | Default | Setting (root `.env`) | Answer above it |
|---|---|---|---|
| Size of the file | 20 MiB | `EXTRACT_MAX_BYTES` (at most 100 MiB) | `413 file_too_large` |
| Pages of a PDF | 500 | `EXTRACT_MAX_PAGES` (at most 1000) | `413 too_many_pages` |
| Pages read by OCR (PDF), pages of a TIFF | 50 | `EXTRACT_MAX_OCR_PAGES` (at most 200) | `413 too_many_scanned_pages` |
| Pixels of a picture or TIFF page | 60,000,000 | fixed | `413 image_too_large` |
| Unpacked size of an OOXML or ODF file | 200 MiB, 10,000 members | fixed | `413 content_too_large` |
| Text of one answer | 2,000,000 characters | fixed | `200` with `truncated: true` |
| What the parser answers for a PDF or an office file | 32 MiB, about 30 million characters of text | fixed | `413 content_too_large` |
| Receiving the file | 60 s | fixed | connection closed |
| Reading the file | 180 s | fixed | `504 timeout` |
| Files in work at once | 2 | fixed | `429 busy` |

The limit of pixels holds for a picture sent on its own and for a TIFF. It does not reach a
picture inside an office file, which is read by OCR whatever its size: the time limit and the
memory limit of the Tika container bound it. When a picture needs more memory than that, it
adds no text to the answer and the kernel ends the process that read it; the service goes on,
and the next file is read as usual.

A page read by OCR takes about one to three seconds, depending on the page and the processor,
so with a raised `EXTRACT_MAX_OCR_PAGES` a long scan can end in `504 timeout`.

`GET /v1/limits` returns the values in force:

```json
{"max_bytes": 20971520, "max_pages": 500, "max_ocr_pages": 50, "max_pixels": 60000000,
 "max_characters": 2000000, "timeout_seconds": 180}
```

A caller takes the limits from there rather than repeating them, and allows at least 250
seconds for one request (sending, then reading).

## Errors

Every error has the same body; `limit` is present where a number was exceeded. The `message` is
English text for logs; a user interface words its own from `code`.

```json
{"error": {"code": "file_too_large", "message": "the file holds more than 20971520 bytes",
           "limit": 20971520}}
```

| Status | `code` | Meaning | Try again |
|---|---|---|---|
| 400 | `bad_request` | empty body or invalid `Content-Length` | no |
| 411 | `length_required` | no `Content-Length`, or a chunked body | no |
| 413 | `file_too_large`, `too_many_pages`, `too_many_scanned_pages`, `image_too_large`, `content_too_large` | above a limit | no |
| 415 | `unsupported_type` | a type that is not taken | no |
| 422 | `encrypted` | protected by a password | no |
| 422 | `unreadable` | damaged, or the parser gave up on it | no |
| 429 | `busy` | two files are in work, or the parser is busy with other files | after `Retry-After` |
| 500 | `internal` | error of the service | no |
| 502 | `engine_failed` | the parser answered unexpectedly | no |
| 503 | `unavailable` | the parser does not answer | after `Retry-After` |
| 504 | `timeout` | not read within 180 seconds | no |

## When the service is not there

The workplace starts and works without it and takes text files only. Three cases look alike to
it: `WORK_EXTRACT_URL` is empty, the name does not resolve or the connection is refused (the
service is stopped or still starting), and `503 unavailable` (the parser is not ready; Tika
takes up to a minute to start). `GET /healthz` answers `200` while the service and the parser
answer, else `503`.

## Operation

- Nothing is kept after the answer. The service writes no file and has no volume; Tika works in
  memory (`/tmp` is a `tmpfs`) and deletes its working files with the parse. Neither logs file
  names or content: `papaia-extract` writes one line per file with status, type, size and
  duration (`docker logs`).
- Tika has four parser processes, shared with the RAG system; the workplace uses at most two of
  them at once. While all four are busy, a file of the workplace waits up to 60 seconds and then
  gets `429 busy`. Stopping the profile `rag` or `work` alone (`papaia-ctl stop --profiles=rag`)
  also stops the Tika server until the next `papaia-ctl start`; `papaia-extract` answers `503`
  meanwhile. Switching `rag` off (`setup --no-rag`, then `start`) keeps it for the workplace.
- Memory: Tika takes about 0.9 GB at rest and up to about 2 GB while it reads scans; its
  container is capped at `QI_TIKA_MEM_LIMIT` (6 GB). `papaia-extract` takes about 50 MB, up to
  450 MB with two files of 100 MiB, and is capped at 768 MB.
