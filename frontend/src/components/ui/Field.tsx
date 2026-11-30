import type { ComponentPropsWithRef, ReactNode } from 'react'

import { cx } from '../../lib/cx'

const control =
  'min-h-10 w-full rounded-md border border-border-control bg-surface px-3 text-base text-text placeholder:text-text-subtle disabled:cursor-not-allowed disabled:bg-surface-sunken disabled:text-text-disabled'

interface FieldProps {
  label: string
  htmlFor: string
  hint?: string
  className?: string
  children: ReactNode
}

/** Label + control + optional hint. The label is always visible: placeholders are not labels. */
export function Field({ label, htmlFor, hint, className, children }: FieldProps) {
  return (
    <div className={className}>
      <label htmlFor={htmlFor} className="mb-1 block text-sm font-medium text-text">
        {label}
      </label>
      {children}
      {hint ? <p className="mt-1 text-xs text-text-subtle">{hint}</p> : null}
    </div>
  )
}

export function TextInput({ className, ...rest }: ComponentPropsWithRef<'input'>) {
  return <input className={cx(control, className)} {...rest} />
}

export function Select({ className, ...rest }: ComponentPropsWithRef<'select'>) {
  return <select className={cx(control, 'pr-8', className)} {...rest} />
}

export function Textarea({ className, ...rest }: ComponentPropsWithRef<'textarea'>) {
  return <textarea className={cx(control, 'py-2', className)} {...rest} />
}
