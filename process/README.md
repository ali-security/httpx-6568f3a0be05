# CVE-2026-142228 backport to httpx 0.29.0

Decompression bomb (data amplification): a small, highly compressed response
could decode into a lot of memory at once. The fix comes from encode/httpx
PR #3889 and PR #3907.

## Upstream commits ported

| Commit | What it does | Status |
|--------|--------------|--------|
| f203941 | Decode gzip/deflate/br in bounded 256 KiB steps; `ContentDecoder.decode` yields chunks; `MultiDecoder` passes each chunk down the chain | Applied, minus the `pyproject.toml` hunk (see below) |
| 0fc84c9 | Reject responses with more than five content encodings | Applied as-is |
| 945fa1e | Streaming requests close followed redirect and auth challenge responses without decoding them (`_MAX_DRAIN_BYTES`, `_discard_response`, `_adiscard_response`, `stream` passed through `send`, `_send_handling_auth`, `_send_handling_redirects`, sync and async) | Applied as-is, with its tests in `tests/client/test_redirects.py` and `tests/client/test_auth.py` |
| 47adc23 | Close the inner async generators when `aiter_raw` stops early (`BoundAsyncStream.__aiter__`, `Response.aiter_raw`) | Applied as-is |
| 76d4342 | Decode zstd in bounded steps | Re-implemented on `zstandard`, see below |

## Hunks left out

- **f203941 `pyproject.toml`** (`brotli>=1.2.0`, `brotlicffi>=1.2.0.0` in the
  `brotli` extra): left out because it changes the wheel's `Requires-Dist`.
  The code keeps the upstream guard: Brotli needs `output_buffer_limit` and
  `can_accept_more_data` (Brotli 1.2) to bound each step, so with an older
  `brotli`/`brotlicffi` installed, `br` is not advertised in
  `Accept-Encoding` and is not decoded, as upstream does.
- **f203941 / 76d4342 `README.md`, `docs/index.md`, `docs/quickstart.md`**:
  documentation only.
- **76d4342 `pyproject.toml`** (`zstandard>=0.18.0` replaced by
  `backports.zstd>=1.0.0; python_version < '3.14'`) and the switch from
  `zstandard` to `compression.zstd` / `backports.zstd` in
  `httpx/_decoders.py`: left out, as it changes `Requires-Dist` and would stop
  zstd decoding for users who have only the `zstandard` package installed.
- **76d4342 `requirements.txt`** (mypy 1.17.1 -> 1.18.2, needed for the
  `compression.zstd` types): development tooling only, not needed without
  `compression.zstd`.

## zstd approach (differs from upstream)

`zstandard`'s `decompressobj().decompress()` can't bound its output (it has no
`max_length`), so `ZStandardDecoder.decode` bounds each decompression step by
its input instead: it passes the decompressor slices of
`ZSTD_INPUT_SLICE_SIZE = 8` bytes. A zstd block decodes to 128 KiB at most and
takes at least 4 bytes of input (an RLE block: a 3-byte header and one byte),
so one step completes at most two blocks, which is at most
`DECOMPRESSION_CHUNK_SIZE` (256 KiB). The output of the steps is gathered and
yielded in chunks of `DECOMPRESSION_CHUNK_SIZE`, with whatever remains yielded
at the end of the input chunk, so ordinary responses still decode to one chunk
per network chunk.

As upstream does, the decoder starts a new decompressor at every frame
boundary, including one at the end of a slice or a chunk, feeding the
decompressor's `unused_data` (at most 7 bytes) to the next one, and it tracks
whether the input ends on a frame boundary (`at_valid_eof`), so that `flush()`
raises `DecodingError("Zstandard data is incomplete")` for a truncated last
frame. An empty input chunk is ignored, so flushing a chain of decoders no
longer fails after the last zstd frame.

The trade-off is speed: zstd responses decode with one decompressor call per
8 input bytes.

## Tests

- Ported from f203941, 0fc84c9, 945fa1e, 47adc23 as-is.
- Ported from 76d4342, with the `zstandard` API instead of `compression.zstd`
  (`zstd.ZstdCompressor(write_checksum=True)` for the checksum flag):
  `test_zstd_truncated` (`[:-1]`), `test_zstd_frames_across_chunks`,
  `test_zstd_complete_frame_then_truncated_frame`,
  `test_zstd_with_other_encodings`, `test_zstd_output_of_exactly_one_step`,
  and the zstd cases of `test_highly_compressed_content_decodes_in_bounded_chunks`.
- Added: `test_zstd_decompression_steps_are_bounded` (records the output of
  every `zstandard` decompression step for an RLE zstd bomb, and checks that
  none exceeds 256 KiB), `test_zstd_frames_across_input_slices` and
  `test_zstd_truncated_across_input_slices` (frames that start and end on
  slice boundaries).

# CVE-2026-142229 backport to httpx 0.29.0

Content-Encoding layer count (allocation without limits): a response with a
huge `Content-Encoding` header, or many `Content-Encoding` fields, was split
into one list element per comma before any check ran, and empty or unknown
elements never counted towards the five-decoder limit of 0fc84c9. The fix
comes from encode/httpx commit 31bac428 (PR #3922).

## Upstream commits ported

| Commit | What it does | Status |
|--------|--------------|--------|
| 31bac428 / PR #3922 | `Response._get_content_decoder` counts the Content-Encoding layers (commas + 1 per field) before splitting the values, and raises `DecodingError("Too many Content-Encoding layers")` when there are more than five; the values are then split lazily | Applied on top of 0fc84c9 (CVE-2026-142228), see below |

## Adaptation

- 31bac428 was written against a tree without 0fc84c9. Here the new pre-split
  bound sits above 0fc84c9's `MAX_CONTENT_ENCODINGS` decoder-count check,
  which is kept. The bound uses the existing `MAX_CONTENT_ENCODINGS` (5)
  constant instead of a literal `5`, and passes `request=self._request` like
  the existing `DecodingError` raise in the same method. `DecodingError` was
  already imported by 0fc84c9.
- 0fc84c9's `test_at_most_five_content_encodings` accepted
  `gzip, gzip, gzip, gzip, gzip, foo,` (seven list elements). Empty and
  unknown elements now count as layers, so that header is now rejected; the
  test's first header is trimmed to `gzip, gzip, gzip, gzip, gzip` and its
  comment updated.

## Tests

- Ported from PR #3922 (the annotated version of 31bac428's test):
  `test_content_encoding_layer_limit`.
- Added: `test_content_encoding_layer_limit_counts_unknown_and_empty_elements`
  (100 000 empty elements, 100 000 unknown elements, six unknown fields, six
  empty fields), which 0fc84c9 alone did not reject.
