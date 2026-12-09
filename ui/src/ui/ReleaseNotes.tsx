import { Fragment } from 'react';
import type { Locale } from '../i18n/types';
import { parseReleaseNotes, type InlineToken } from './releaseNotesModel';

function InlineRun({ tokens }: { tokens: InlineToken[] }) {
  return (
    <>
      {tokens.map((tk, i) => {
        if (tk.kind === 'bold') {
          return (
            <strong key={i} className="font-semibold text-[var(--text)]">
              <InlineRun tokens={tk.children} />
            </strong>
          );
        }
        if (tk.kind === 'code') {
          return (
            <code
              key={i}
              className="mono mx-0.5 rounded-[4px] border border-[var(--line)] bg-[var(--surface)] px-1 py-[1px] text-[11px] font-normal text-[var(--text)]"
            >
              {tk.text}
            </code>
          );
        }
        return <Fragment key={i}>{tk.text}</Fragment>;
      })}
    </>
  );
}

/** 安全渲染更新说明（纯 React 节点，绝不使用 dangerouslySetInnerHTML）。 */
export function ReleaseNotes({ notes, locale }: { notes: string; locale: Locale }) {
  const blocks = parseReleaseNotes(notes, locale);
  return (
    <div className="mt-2 space-y-2.5 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] p-3 text-[length:var(--fs-caption)] leading-relaxed text-[var(--text)]">
      {blocks.map((block, idx) => {
        if (block.kind === 'heading') {
          return (
            <div key={idx} className="text-[11px] font-semibold tracking-[0.02em] text-[var(--muted)]">
              {block.text}
            </div>
          );
        }
        if (block.kind === 'list') {
          return (
            <ul key={idx} className="space-y-1.5 pl-4 text-[var(--text)]">
              {block.items.map((item, j) => (
                <li key={j} className="list-disc marker:text-[var(--faint)] break-words">
                  <InlineRun tokens={item} />
                </li>
              ))}
            </ul>
          );
        }
        return (
          <p key={idx} className="break-words text-[var(--text)]">
            <InlineRun tokens={block.tokens} />
          </p>
        );
      })}
    </div>
  );
}
