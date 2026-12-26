// Remembers the size each kind of modal was resized to (its CSS
// `resize: both` handle), per viewer, and reopens it at that size.
//
// Every modal carries `data-size-key` (its component's name). The browser's
// resize handle writes the new size as the element's inline width/height,
// so watching that attribute catches exactly a user's resize -- nothing
// here runs per modal. A preference of this window only: localStorage, and
// any storage failure just means default sizes. A modal whose content
// comes and goes (a progress window's files in progress: `.modal--fit-height`)
// keeps only its width: its height follows its content, never a scrollbar.

const PREFIX = 'modalSize:'

interface Size {
  width: string
  height: string
}

function load(key: string): Size | null {
  try {
    const raw = localStorage.getItem(PREFIX + key)
    if (!raw) return null
    const size = JSON.parse(raw) as Size
    return typeof size.width === 'string' && typeof size.height === 'string' ? size : null
  } catch {
    return null
  }
}

function save(key: string, size: Size) {
  try {
    localStorage.setItem(PREFIX + key, JSON.stringify(size))
  } catch {
    // Not kept: the default size next time.
  }
}

function track(modal: HTMLElement) {
  const key = modal.dataset.sizeKey
  if (!key || modal.dataset.sizeTracked) return
  modal.dataset.sizeTracked = '1'
  const fitHeight = modal.classList.contains('modal--fit-height')
  const saved = load(key)
  if (saved) {
    // CSS min/max still apply: a size from a bigger screen is clamped.
    modal.style.width = saved.width
    if (!fitHeight) modal.style.height = saved.height
  }
  new MutationObserver(() => {
    const { width, height } = modal.style
    if (fitHeight) {
      if (width) save(key, { width, height: '' })
    } else if (width && height) {
      save(key, { width, height })
    }
  }).observe(modal, { attributes: true, attributeFilter: ['style'] })
}

// Starts watching the document for modals (once, at startup).
export function rememberModalSizes() {
  const scan = (root: ParentNode) => {
    root.querySelectorAll<HTMLElement>('[data-size-key]').forEach(track)
  }
  scan(document)
  new MutationObserver((records) => {
    for (const r of records) {
      r.addedNodes.forEach((n) => {
        if (n instanceof HTMLElement) {
          if (n.dataset.sizeKey) track(n)
          scan(n)
        }
      })
    }
  }).observe(document.body, { childList: true, subtree: true })
}

// Forgets every remembered size (Réglages): modals open at their default
// size again -- the ones open now included.
export function resetModalSizes() {
  try {
    for (let i = localStorage.length - 1; i >= 0; i--) {
      const key = localStorage.key(i)
      if (key?.startsWith(PREFIX)) localStorage.removeItem(key)
    }
  } catch {
    // Nothing stored to forget.
  }
  document.querySelectorAll<HTMLElement>('[data-size-key]').forEach((modal) => {
    modal.style.width = ''
    modal.style.height = ''
  })
}
