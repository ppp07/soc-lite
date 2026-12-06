import { Check, Copy } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'

import { Button } from '../../components/ui/Button'
import type { IssuedKey } from './useIssuedKey'

interface IssuedKeyDialogProps {
  issued: IssuedKey
  /** Any user activity inside the dialog: restarts the idle timer. */
  onActivity: () => void
  onClose: () => void
}

/**
 * Shows a new API key once. A native modal <dialog>: focus is trapped and the page behind is
 * inert. Every way of leaving (Close, Escape, a click on the backdrop) goes through `request
 * Close`: if the key has been neither copied nor acknowledged, the user is asked first, because it
 * can never be shown again. The key is plain text in a read-only field so it can be selected; it is
 * never written to an attribute other than that field's value, nor to the title or any live region.
 */
export function IssuedKeyDialog({ issued, onActivity, onClose }: IssuedKeyDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [copied, setCopied] = useState(false)
  const [saved, setSaved] = useState(false)
  const [copyFailed, setCopyFailed] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const safe = copied || saved

  const requestClose = () => {
    if (safe) onClose()
    else setConfirming(true)
  }
  const requestCloseRef = useRef(requestClose)
  useEffect(() => {
    requestCloseRef.current = requestClose
  })

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    const opener = document.activeElement
    const returnFocus = issued.returnFocus
    if (!dialog.open) dialog.showModal()
    // Escape must not close the dialog behind the confirmation's back.
    const onCancel = (event: Event) => {
      event.preventDefault()
      requestCloseRef.current()
    }
    const onClick = (event: MouseEvent) => {
      if (event.target === dialog) requestCloseRef.current()
    }
    dialog.addEventListener('cancel', onCancel)
    dialog.addEventListener('click', onClick)
    return () => {
      dialog.removeEventListener('cancel', onCancel)
      dialog.removeEventListener('click', onClick)
      if (dialog.open) dialog.close()
      // The button that issued the key is disabled while it works, so it is not where focus was
      // when this opened; return to the control the issuer named, or else the opener.
      const target = returnFocus?.isConnected ? returnFocus : opener
      if (target instanceof HTMLElement && target.isConnected) target.focus()
    }
  }, [issued.returnFocus])

  const copy = () => {
    onActivity()
    navigator.clipboard.writeText(issued.value).then(
      () => {
        setCopied(true)
        setCopyFailed(false)
      },
      () => {
        setCopyFailed(true)
      },
    )
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="issued-key-title"
      onPointerMove={onActivity}
      onKeyDown={onActivity}
      onPointerDown={onActivity}
      className="m-auto w-full max-w-xl rounded-lg border border-border bg-surface p-0 text-text shadow-lg backdrop:bg-overlay"
    >
      <div className="space-y-4 p-card">
        <div>
          <h2 id="issued-key-title" className="text-lg">
            New API key
          </h2>
          <p className="text-sm text-text-muted">
            For source <strong>{issued.sourceName}</strong>, named “{issued.keyName}”.
          </p>
        </div>
        <div role="note" className="rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
          <p className="font-medium">This is the only time the key is shown.</p>
          <p>
            Copy it into your collector&apos;s configuration or a secrets manager now. It is not
            stored by this page, and it disappears when you close this window, leave the page, sign
            out, or leave it idle for 2 minutes. If it is lost, revoke it and issue a new one.
          </p>
        </div>
        <div>
          <label htmlFor="issued-key-value" className="mb-1 block text-sm font-medium">
            API key
          </label>
          <input
            id="issued-key-value"
            readOnly
            value={issued.value}
            autoComplete="off"
            spellCheck={false}
            onFocus={(e) => {
              e.currentTarget.select()
            }}
            className="min-h-10 w-full rounded-md border border-border-control bg-surface-sunken px-3 type-data"
          />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Button
            variant="secondary"
            onClick={copy}
            leadingIcon={
              copied ? (
                <Check className="size-4" aria-hidden="true" />
              ) : (
                <Copy className="size-4" aria-hidden="true" />
              )
            }
          >
            {copied ? 'Copied' : 'Copy key'}
          </Button>
          {copyFailed ? (
            <span role="status" className="text-sm text-coral-ink">
              Copying was blocked by the browser. Select the key above and copy it by hand.
            </span>
          ) : null}
        </div>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 size-5 accent-accent"
            checked={saved}
            onChange={(e) => {
              onActivity()
              setSaved(e.target.checked)
            }}
          />
          I have stored this key somewhere safe.
        </label>
        {confirming ? (
          <div
            role="alertdialog"
            aria-label="Close without saving the key"
            className="rounded-md bg-surface-sunken p-3 text-sm"
          >
            <p>
              You have not copied this key or confirmed that you stored it.{' '}
              <strong>It cannot be shown again.</strong> Close anyway?
            </p>
            <div className="mt-2 flex gap-2">
              <Button size="sm" onClick={onClose}>
                Close without the key
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setConfirming(false)
                }}
              >
                Go back to the key
              </Button>
            </div>
          </div>
        ) : null}
        <div className="flex justify-end">
          <Button onClick={requestClose}>Done</Button>
        </div>
      </div>
    </dialog>
  )
}
