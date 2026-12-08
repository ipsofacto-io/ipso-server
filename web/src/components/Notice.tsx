import { CheckCircle, Info, WarningCircle } from '@phosphor-icons/react';
import type { HTMLAttributes, ReactNode, Ref } from 'react';

export type NoticeTone = 'info' | 'error' | 'verified';

export interface NoticeProps extends Omit<HTMLAttributes<HTMLDivElement>, 'role'> {
  tone?: NoticeTone;
  title?: string;
  children?: ReactNode;
  ref?: Ref<HTMLDivElement>;
}

/**
 * Full 1px bordered notice with subtle background tint and leading Phosphor icon.
 * Note: tone="verified" uses --menta* and is strictly reserved for Verified status only.
 */
export function Notice({ tone = 'info', title, children, className, ref, ...rest }: NoticeProps) {
  const toneClass = tone === 'error' ? 'p-notice-error' : tone === 'verified' ? 'p-notice-verified' : '';
  const classes = ['p-notice', toneClass, className].filter(Boolean).join(' ');
  const IconComponent = tone === 'error' ? WarningCircle : tone === 'verified' ? CheckCircle : Info;

  return (
    <div ref={ref} {...rest} className={classes} role={tone === 'error' ? 'alert' : 'status'}>
      <span className="p-notice-icon" aria-hidden="true">
        <IconComponent size={18} weight="regular" />
      </span>
      <div className="p-notice-body">
        {title ? <p className="p-notice-title">{title}</p> : null}
        {children}
      </div>
    </div>
  );
}
