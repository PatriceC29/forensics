import { findMessengerMessagePosition } from '../api/tauri'
import { useAppStore } from '../store/useAppStore'

// Opens a message in its conversation, landing on it (the conversation loads
// the page that holds it, goes to it and marks it for a moment): what the
// tags view does with a message, and its bottom half's "Aller à la conversation".
export async function openMessengerMessage(id: number): Promise<void> {
  const found = await findMessengerMessagePosition(id)
  if (!found) return
  const [chatId, position] = found
  const store = useAppStore.getState()
  store.setPendingMessengerSelection({ chatId, messageId: id, position })
  store.setActiveArtifactView({ kind: 'messenger', scope: { kind: 'chat', id: chatId } })
}
