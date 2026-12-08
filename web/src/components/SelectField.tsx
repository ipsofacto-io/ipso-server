import { useId, type ReactNode, type SelectHTMLAttributes } from 'react';

export interface SelectFieldProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label: string;
  hint?: string;
  /** Replaces the hint and turns the border carminio, as the kit's text field does. */
  error?: string;
  children: ReactNode;
}

/** A labelled native select matching the portal form field geometry. */
export function SelectField({ label, hint, error, className, id, children, ...rest }: SelectFieldProps) {
  const auto = useId();
  const fieldId = id ?? `ip-select-${auto}`;
  const describedBy = error ? `${fieldId}-err` : hint ? `${fieldId}-hint` : undefined;
  const fieldClasses = ['p-field', error ? 'p-field-invalid' : '', className].filter(Boolean).join(' ');

  return (
    <div className={fieldClasses}>
      <label className="p-field-label" htmlFor={fieldId}>
        {label}
      </label>
      <select
        {...rest}
        id={fieldId}
        className="p-select"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
      >
        {children}
      </select>
      {error ? (
        <div id={`${fieldId}-err`} className="p-field-error">
          {error}
        </div>
      ) : hint ? (
        <div id={`${fieldId}-hint`} className="p-field-hint">
          {hint}
        </div>
      ) : null}
    </div>
  );
}
