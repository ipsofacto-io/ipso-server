import { useEffect, type ReactNode } from 'react';

/** Sets the title of the tab: the view first, then the name. */
export function useTitle(title: string): void {
  useEffect(() => {
    document.title = `${title} · ipso`;
  }, [title]);
}

export interface PageProps {
  title: string;
  intro?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}

export function Page({ title, intro, subtitle, actions, children }: PageProps) {
  useTitle(title);
  const lead = subtitle ?? intro;
  return (
    <section className="page">
      <header className="p-page-head">
        <div className="p-page-title-group">
          <h1 className="p-page-title">{title}</h1>
          {lead ? <p className="p-page-subtitle">{lead}</p> : null}
        </div>
        {actions ? <div className="p-page-actions">{actions}</div> : null}
      </header>
      {children}
    </section>
  );
}
