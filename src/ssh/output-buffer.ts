import { StringDecoder } from 'node:string_decoder';
import type { OutputTruncation } from '../types.js';

/**
 * Bounded accumulation for a command's stdout and stderr.
 *
 * The cap is `maxOutputBytes`, counted, as it always was, in JavaScript string length
 * (UTF-16 code units), not bytes on the wire. `head` keeps the start of the stream and
 * `tail` keeps the end; which one an operator wants depends on the command, and for a
 * `grep` over a large log it is the end.
 *
 * Tail mode never hands back a partial first line when the window holds a line break.
 * Redaction runs on this module's output, and its name-keyed layer reads the name to
 * the left of `=` or `Bearer`: a cut through `DB_PASSWORD=...` that left `SSWORD=...`
 * would pass the value through unmasked. Head mode never had that exposure, because it
 * cuts at the end, where the name has already been kept. So the window starts after the
 * first line break past the cut, and only a window with no line break in it is cut
 * mid-line — then at a character boundary, never inside a surrogate pair.
 */

/**
 * Append a chunk under a cap.
 *
 * Head mode is the historical behaviour, kept exactly: stop appending once the buffer
 * has reached the cap, so the chunk that crosses it is kept whole and the result can
 * exceed the cap by up to one chunk. Tail mode always appends and, once the buffer
 * passes twice the cap, trims it back to one cap's worth. The slack keeps the trim
 * amortised; trimming on every chunk would copy the buffer per chunk.
 */
export function appendCapped(
  previous: string,
  chunk: string,
  maxChars: number,
  mode: OutputTruncation,
): string {
  if (mode === 'head') return previous.length >= maxChars ? previous : previous + chunk;
  const next = previous + chunk;
  return next.length > maxChars * 2 ? tailWindow(next, maxChars) : next;
}

/**
 * The value the caller sees: head output untouched, tail output trimmed to at most one
 * cap, starting on a line boundary where the window allows it.
 */
export function finalizeCapped(value: string, maxChars: number, mode: OutputTruncation): string {
  if (mode === 'head' || value.length <= maxChars) return value;
  return tailWindow(value, maxChars);
}

/**
 * The last `maxChars` of `value` at most, moved forward to the next line start. Both
 * callers pass a value longer than `maxChars`, so `cut` is positive, and a cap of 0
 * keeps nothing rather than reaching `slice(-0)`, which would keep everything.
 */
function tailWindow(value: string, maxChars: number): string {
  const cut = value.length - maxChars;
  if (value[cut - 1] === '\n') return value.slice(cut);
  const lineBreak = value.indexOf('\n', cut);
  // A break with text after it: start there. A break only at the very end (or none)
  // means the window is one line; dropping it would return nothing.
  if (lineBreak !== -1 && lineBreak + 1 < value.length) return value.slice(lineBreak + 1);
  const code = value.charCodeAt(cut);
  const lowSurrogate = code >= 0xdc00 && code <= 0xdfff;
  return value.slice(lowSurrogate ? cut + 1 : cut);
}

/** Enforce the byte budget after redaction, including any truncation notice. */
export function limitUtf8(value: string, maxBytes: number, notice = ''): string {
  if (Buffer.byteLength(value) <= maxBytes) return value;
  const suffix = Buffer.byteLength(notice) <= maxBytes ? notice : '';
  const output = Buffer.alloc(maxBytes - Buffer.byteLength(suffix));
  // Buffer.write never writes a partial multibyte character.
  const length = output.write(value);
  return output.toString('utf8', 0, length) + suffix;
}

/**
 * Explicit per-tool limits are byte limits. Retain only the requested window,
 * including across partial UTF-8 sequences, without retaining the backing
 * allocation of a large SSH packet. Profile-only limits continue to use the
 * historical appendCapped / finalizeCapped behavior above.
 */
export class ByteWindow {
  private readonly bytes: Buffer;
  private used = 0;
  private startsLine = true;

  constructor(maxBytes: number, private readonly mode: OutputTruncation) {
    this.bytes = Buffer.alloc(maxBytes);
  }

  append(data: Buffer): void {
    const cap = this.bytes.length;
    if (!cap) return;
    if (this.mode === 'head') {
      this.used += data.copy(this.bytes, this.used);
      return;
    }
    const drop = this.used + data.length - cap;
    if (drop > 0) {
      this.startsLine = (drop <= this.used ? this.bytes[drop - 1] : data[drop - this.used - 1]) === 10;
      if (drop >= this.used) {
        data.copy(this.bytes, 0, data.length - cap);
        this.used = cap;
        return;
      }
      this.bytes.copyWithin(0, drop, this.used);
      this.used -= drop;
    }
    this.used += data.copy(this.bytes, this.used);
  }

  text(): string {
    const data = this.bytes.subarray(0, this.used);
    let start = 0;
    if (!this.startsLine) {
      const lineBreak = data.indexOf(10);
      if (lineBreak !== -1 && lineBreak + 1 < data.length) start = lineBreak + 1;
      while (start < data.length && (data[start] & 0xc0) === 0x80) start++;
    }
    // Do not flush an incomplete final character. Malformed input may expand
    // to replacement characters, so also bound the encoded display value.
    return limitUtf8(new StringDecoder('utf8').write(data.subarray(start)), this.bytes.length);
  }
}
