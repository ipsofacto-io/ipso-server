import { Info, WarningCircle } from '@phosphor-icons/react';
import type { HTMLAttributes, ReactNode, Ref } from 'react';

export type NoticeTone = 'info' | 'error';

export interface NoticeProps extends Omit<HTMLAttributes<HTMLDivElement>, 'role'> {
  tone?: NoticeTone;
  title?: string;
  children?: ReactNode;
  ref?: Ref<HTMLDivElement>;
}

/** Notices describe an action or error. Only DecisionStatus reports verification. */
export function Notice({ tone = 'info', title, children, className, ref, ...rest }: NoticeProps) {
  const classes = ['p-notice', tone === 'error' && 'p-notice-error', className].filter(Boolean).join(' ');
  const IconComponent = tone === 'error' ? WarningCircle : Info;

  return (
    <div ref={ref} {...rest} className={classes} role={tone === 'error' ? 'alert' : 'status'}>
      <span className="p-notice-icon" aria-hidden="true">
        <IconComponent size={20} weight="regular" />
      </span>
      <div className="p-notice-body">
        {title ? <p className="p-notice-title">{title}</p> : null}
        {children}
      </div>
    </div>
  );
}
