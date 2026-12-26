// The codes of WhatsApp's business templates (promotions, codes, notices): a
// message whose text the store keeps in a record of its own.
const TEMPLATE_CODES = new Set(['19', '20', '23', '24', '30', '32', '41', '42'])

// The key under `messenger.messageKind` of a message kind, and the code it
// names when it is a kind the application has and this does not know.
export function messageKindKey(kind: string): { key: string; code: string } {
  if (!kind.startsWith('other:')) return { key: kind, code: '' }
  const code = kind.slice(6)
  return { key: TEMPLATE_CODES.has(code) ? 'template' : 'other', code }
}
