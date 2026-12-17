/**
 * Untrusted text is displayed, never interpreted. React already escapes text, so markup stays
 * characters; in addition, characters that could make text look different from what it is
 * (bidirectional overrides, zero-width and other invisible format characters, control
 * characters) are shown as visible markers, and very long text is cut with a visible note.
 */

// Bidi controls, zero-width characters, word joiner, BOM, soft hyphen, and C0/C1 controls other
// than tab and newline.
const HIDDEN =
  // eslint-disable-next-line no-control-regex
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/gu;

export const MAX_DISPLAY_CHARS = 8_000;

export interface Displayed {
  readonly text: string;
  readonly hiddenCharacters: number;
  readonly truncated: boolean;
}

export function displayText(raw: string, max: number = MAX_DISPLAY_CHARS): Displayed {
  let hidden = 0;
  const visible = raw.replace(HIDDEN, (c) => {
    hidden += 1;
    return `[U+${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, '0') ?? '????'}]`;
  });
  const truncated = visible.length > max;
  return {
    text: truncated ? visible.slice(0, max) : visible,
    hiddenCharacters: hidden,
    truncated,
  };
}
