---
adr: 0050
title: Extract document text for the workplace with Apache Tika behind a gate
status: Proposed
date: 2026-12-23
deciders:
  - marko-boehm
tags:
  - security
  - work
  - rag
supersedes: null
superseded_by: null
---

# 0050. Extract document text for the workplace with Apache Tika behind a gate

## Context

The workplace (`work`, a mandatory profile) has to read documents and pictures that people
attach, and its backend must not parse foreign files itself (Fidonis/papaia#924,
Fidonis/papaia-work#57). The platform had text extraction only inside the optional profile
`rag`: Apache Tika without an OCR engine, and docling-serve with `rag-docling`. German scans
have to work, an installation without `rag` has to have it, and with both profiles on the
engine has to run once. The files are foreign input: the service has to survive oversized,
damaged and hostile ones.

Two engines were measured with the same synthetic German files on one Docker host: a PDF with a
text layer (3 pages), the same text as a Word file, the same pages as a scan without a text
layer, and a photo of a sign. One run each; the figures compare the candidates and are not a
benchmark.

| | Tika 4.3.0 `-full`, OCR `deu+eng` | docling-serve 1.40.0 CPU, EasyOCR `de,en` | docling-serve, default OCR (RapidOCR) | Tika 4.3.0 `-full`, default OCR language |
|---|---|---|---|---|
| PDF with text: character errors, time | 0.6 %, 0.6 s | 0 %, 8 s | | |
| Word file | 0 %, 0.4 s | 0 %, 2 s | | |
| Scan: character errors, words found, umlauts, time | 0.4 %, 100 %, 76/76, 3.5 s | 0.3 %, 97.8 %, 76/76, 18 s | 10.6 %, 84 %, 67/76 | 5.1 %, 72 %, 0/76 |
| Picture | 0 %, 0.4 s | 0 %, 16 s | | |
| Memory at rest and peak | 0.6 GB, 0.8 GB (2.2 GB with several scans) | 0.8–1.2 GB, 6 GB | | |
| Image, unpacked (download) | 2.1 GB (0.6 GB) | 7.8 GB (2.3 GB) | | |

docling reads layout better: it keeps the tables of a scan, which Tika turns into lines. Its
memory grew with every scan, its German recognition needs a setting and a writable directory
in the image, and its image is nearly four times as large. The slim Tika image (0.65 GB) has
no OCR engine.

## Decision

1. **Apache Tika, the `-full` image, is the engine.** `qdrant-ingest-tika` moves to it and runs
   for the profiles `rag` and `work`; it is the one Tika server of the platform.
2. **OCR only where it is asked for.** OCR is off in the server's default parser, so the
   ingester and the search server read their files as before (compared over 45 results of 15
   files: identical). The preset `workplace` switches it on with `deu+eng`
   (`ai/rag/tika-config.json`).
3. **A gate in front of it.** `papaia-extract`, an own image of the core with one
   standard-library program, is the API the workplace calls ([extraction.md](../extraction.md)).
   Tika alone cannot hold the limits or report failures usably: it cuts a PDF at its page limit
   and answers `200`, answers `200` for an encrypted, damaged or timed-out file, has one limit
   of the request size for all callers, and no proxy can count pages. The gate looks at each
   file first with the preset `workplace-probe` (no OCR, no embedded files) and applies the
   limits for size, pages, pages read by OCR, pixels and the unpacked size of a zip
   container before anything is read with OCR. It takes two files at once, half of the four
   parser processes of Tika, and answers `429` beyond.
4. **One internal network** `papaia-extract-net` holds the workplace's backend, the gate and
   Tika. It has no route out and no published port, and no add-on may attach the gate. The
   network is the authentication, as for Tika before. With `rag` on, the generated override
   joins Tika to `papaia-rag-extract-net` as well, which amends
   [ADR 0048](0048-separate-the-rag-system-by-network-key-and-route-class.md). The network is
   declared for every installation, not only with a profile, because `work` is mandatory.
5. **Nothing is kept.** Both containers are read-only, without capabilities and with memory and
   process limits; Tika's working files lie in a `tmpfs`. The gate logs no names and no content.
6. **Availability is optional for the caller.** `papaia-work-bff` receives `WORK_EXTRACT_URL`
   and does not depend on the service to start. `doctor extract` checks it.

## Consequences

- Every installation runs Tika from 1.16.0: an image of 2.1 GB (0.6 GB download) more for one that
  did not have `rag`, and about 0.9 GB of memory at rest with its four parser processes, up to
  about 2 GB while scans are read. With `rag` on the image replaces the slim one.
- The extraction network takes a block of the address pool on every installation. The smallest
  pool, 16 blocks, is filled by the core networks and this one: with such a pool there is no
  block left for `rag` or for add-ons, and an installation that used its last one has to enlarge
  the pool before the upgrade ([network.md](../network.md#address-range-of-the-networks)).
- One server parses for the RAG system and the workplace. Its four parser processes are shared, of
  which the workplace takes at most two, so that ingestion and search keep the other half. A busy
  ingestion run can still make the workplace wait, then answer `429`. Parser processes are reused,
  so a file that took over one could see the files parsed by it afterwards.
- Tika, which reads foreign files, is on the same network as the workplace's backend and can
  open connections to its HTTP port, and with `rag` on, also to the ingester and the search
  server. A second network would separate the gate's side from the backend's; the smallest
  address pool cannot hold it.
- The gate's limit of pixels does not reach pictures inside office files: looking into every
  container format would repeat the parser. Measured with embedded pictures of 0.9 and 4
  gigapixels, two at once: the kernel ended processes in Tika's container, every request was
  answered, nothing restarted and the next file was read as usual. Such a picture adds no
  text. The ingester shares that container and its memory.
- Tables of scans, pictures and PDFs arrive as lines of text. A layout engine for them would be
  a later decision; the gate's API does not name the engine.
- The image is an upstream image: its scan findings are reported, not gated, and are the same
  as for the slim variant.

## Alternatives considered

- **docling-serve** (measurement above): better tables, at five to forty times the time, three
  to seven times the memory and nearly four times the image.
- **Tika alone, called by the workplace.** Its limits cut silently and its failures answer
  `200`, so every caller would have to repeat the gate.
- **Own parsers in the gate** (or a further service for OCR alone). It would mean maintaining
  parsers for hostile files next to the one the platform already runs.
- **A Tika server of its own for the workplace.** Separates the two, at twice the memory, and
  the requirement was one.
- **Limits at a proxy.** A proxy can bound the size of a request, not pages or pictures.

## References

- [Text extraction for the workplace](../extraction.md)
- [ADR 0032](0032-place-every-network-in-one-operator-given-address-pool.md): the address pool
- [ADR 0048](0048-separate-the-rag-system-by-network-key-and-route-class.md): the RAG networks
