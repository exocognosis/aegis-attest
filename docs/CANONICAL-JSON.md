# Canonical JSON in Aegis format 1.0

<!-- SPDX-License-Identifier: Apache-2.0 -->

Format 1.0 defines `canonical_json(x)` as the bytes Python produces with

```python
json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

`aegis-attest-core::json` reproduces those bytes exactly for every document it accepts. The conformance tests
check this against vectors the Python engine emitted (`fixtures/canonical-vectors.json`) and against a signed
stress bundle full of awkward values (`fixtures/run-canonical-stress.json`).

## Rules, stated precisely

- **Objects:** keys are sorted by Unicode code point (which is the same as UTF-8 byte order). No whitespace anywhere.
- **Strings:** UTF-8, no ASCII escaping. Only `"`, `\`, and U+0000 to U+001F are escaped: `\b \f \n \r \t`, everything
  else as `\u00xx` in lower-case hex. DEL (U+007F), U+2028, U+2029 and `/` are written raw.
- **Integers** (a number token with no `.`, `e` or `E`): written in full, with any size, and `-0` becomes `0`.
- **Floats** (any other number token): parsed as an IEEE-754 double and written the way CPython's `repr(float)` does:
  the shortest digits that round-trip, in fixed notation when the decimal exponent is in [-4, 16) (`0.0001`, `1e+16`
  is the first exponent form), otherwise `d[.ddd]e±XX` with at least two exponent digits (`1e-05`, `1.2345e+22`).
  An integral float keeps `.0` (`1.0`, `100.0`). Negative zero is `-0.0`.
- **`true`, `false`, `null`** as usual.

## Inputs the Rust parser rejects

These have no single meaning across JSON implementations, so a verifier rejects them rather than guess:

| Input | Python `json.loads` |
|---|---|
| Duplicate object keys | keeps the last value |
| `NaN`, `Infinity`, `-Infinity` | accepted; `dumps` writes them back out, which is not JSON |
| A number that overflows a double (`1E400`) | becomes `inf` and is written as `Infinity` |
| Lone UTF-16 surrogate escapes (`"\ud800"`) | accepted; `.encode()` then fails |
| Integers longer than 4300 digits | rejected too (CPython's `int_max_str_digits`) |
| Nesting deeper than 256 | recursion limit, roughly 1000 |
| Leading byte-order mark | rejected too |

## Differences from RFC 8785 (JCS)

Format 1.0 is **not** JCS. A JCS library will produce different bytes, and therefore different hashes and
signature messages, for the following inputs. Each one appears in `fixtures/run-canonical-stress.json`.

| Case | Aegis 1.0 (Python) | RFC 8785 |
|---|---|---|
| Key order | Unicode code points: `"￿"` before `"😀"` | UTF-16 code units: `"😀"` (D83D...) before `"￿"` |
| Integral float `1.0` | `1.0` | `1` |
| Negative zero | `-0.0` | `0` |
| Small exponents | `1e-05`, `1.5e-07` | `0.00001`, `1.5e-7` |
| Large exponents | `1e+16`, `1.2345e+22` | `10000000000000000`, `1.2345e+22` |
| Integers beyond 2^53 | exact (`18446744073709551616`) | converted to a double (`18446744073709552000`) |
| `NaN` / `Infinity` | written as bare words (not JSON) | error |

None of these affect bundles the engine produces today: the fields in signed bodies are strings, small integers,
booleans and a few ratios such as `kill_rate`. They matter for any other implementation of the format, which is
why they are written down. Moving to strict JCS (and DSSE envelopes) is a roadmap item for a future format
version; it will be a new `bundle_version`, never a silent change to 1.0.
