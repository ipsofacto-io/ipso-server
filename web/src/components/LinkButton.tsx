import type { ReactNode } from 'react';
import { Link } from 'react-router';

/** A link inside the app that looks like a button, so a click moves in the router and reloads nothing. */
export function LinkButton({
  to,
  variant = 'secondary',
  size = 'md',
  className,
  children,
}: {
  to: string;
  variant?: 'primary' | 'secondary' | 'quiet' | 'ghost';
  size?: 'md' | 'sm';
  className?: string;
  children: ReactNode;
}) {
  const variantClass = variant === 'quiet' || variant === 'ghost' ? 'p-btn-ghost' : `p-btn-${variant}`;
  const classes = ['p-btn', variantClass, size === 'sm' ? 'p-btn-sm' : '', className].filter(Boolean).join(' ');
  return (
    <Link to={to} className={classes}>
      {children}
    </Link>
  );
}
