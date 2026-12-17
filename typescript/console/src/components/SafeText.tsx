import { displayText } from '../lib/text';

/**
 * Renders untrusted text as inert characters: no HTML, no links, no images, and hidden or
 * direction-changing characters made visible. URLs in the text stay plain text.
 */
export function SafeText({ text, block = false }: { text: string; block?: boolean }) {
  const shown = displayText(text);
  const Tag = block ? 'pre' : 'span';
  return (
    <>
      <Tag className={block ? 'untrusted-text' : 'inline-text'} translate="no">
        {shown.text}
      </Tag>
      {shown.hiddenCharacters > 0 ? (
        <span className="note warn" role="note">
          {' '}
          {shown.hiddenCharacters} hidden or direction-changing character(s) shown as [U+…].
        </span>
      ) : null}
      {shown.truncated ? (
        <span className="note" role="note">
          {' '}
          Text truncated for display.
        </span>
      ) : null}
    </>
  );
}
