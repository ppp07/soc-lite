import { useEffect, useRef } from 'react'

/**
 * A native modal <dialog> opened on mount: focus trap, inert page, Escape, and focus returned to
 * whatever opened it. `onRequestClose` runs for Escape and for a click on the backdrop (the dialog
 * element itself); it may refuse to close by simply not unmounting the dialog.
 */
export function useModalDialog(onRequestClose: () => void) {
  const ref = useRef<HTMLDialogElement>(null)
  const latest = useRef(onRequestClose)
  useEffect(() => {
    latest.current = onRequestClose
  })

  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    const opener = document.activeElement
    if (!dialog.open) dialog.showModal()
    const onCancel = (event: Event) => {
      event.preventDefault() // the owner decides whether and when the dialog goes away
      latest.current()
    }
    const onClick = (event: MouseEvent) => {
      if (event.target === dialog) latest.current()
    }
    dialog.addEventListener('cancel', onCancel)
    dialog.addEventListener('click', onClick)
    return () => {
      dialog.removeEventListener('cancel', onCancel)
      dialog.removeEventListener('click', onClick)
      if (dialog.open) dialog.close()
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus()
    }
  }, [])

  return ref
}
