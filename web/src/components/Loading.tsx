const WIDTH_CLASSES = ['p-w-60', 'p-w-80', 'p-w-40', 'p-w-80', 'p-w-60'] as const;

export interface LoadingProps {
  what: string;
  variant?: 'table' | 'stack' | 'block';
  rows?: number;
}

export function Loading({ what, variant = 'table', rows = 4 }: LoadingProps) {
  const count = Math.max(1, Math.min(rows, 8));

  return (
    <div className="p-skel-stack" role="status" aria-live="polite">
      <span className="p-sr-only">Loading {what}</span>
      {variant === 'block' ? (
        <div className="p-stack-sm" aria-hidden="true">
          <span className="p-skeleton p-skel-line p-w-40" />
          <span className="p-skeleton p-skel-block p-w-100" />
        </div>
      ) : variant === 'stack' ? (
        <div className="p-stack-sm" aria-hidden="true">
          {Array.from({ length: count }, (_, index) => (
            <span key={index} className={`p-skeleton p-skel-line ${WIDTH_CLASSES[index % WIDTH_CLASSES.length]}`} />
          ))}
        </div>
      ) : (
        <div aria-hidden="true">
          {Array.from({ length: count }, (_, index) => (
            <div key={index} className="p-skel-row">
              <span className="p-skeleton p-skel-status" />
              <span className={`p-skeleton p-skel-line ${WIDTH_CLASSES[index % WIDTH_CLASSES.length]}`} />
              <span className="p-skeleton p-skel-id" />
              <span className="p-skeleton p-skel-date" />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
