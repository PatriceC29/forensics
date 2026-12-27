import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { createHost, listHosts, mergeHosts, renameHost } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import { withPurge } from '../../utils/activity'
import { nodeDisplayName } from '../../utils/addedSources'
import { ConfirmDeleteModal } from './ConfirmDeleteModal'

interface ManageHostsModalProps {
  onClose: () => void
}

// "Fusionner ⟨from⟩ dans ⟨into⟩" (§6.4) -- for the case where two sources
// were pinned under separate auto-named hosts and later discovered to be
// the same machine. `hosts` is read straight from the store (already kept
// in sync after every host resolution, see `AppShell.tsx`) rather than a
// second `listHosts()` query, so this can never show a host the tree
// itself doesn't know about yet.
export function ManageHostsModal({ onClose }: ManageHostsModalProps) {
  const { t } = useTranslation()
  const hosts = useAppStore((s) => s.hosts)
  const setHosts = useAppStore((s) => s.setHosts)
  const reassignHost = useAppStore((s) => s.reassignHost)
  const removeHost = useAppStore((s) => s.removeHost)
  const addedSources = useAppStore((s) => s.addedSources)
  const [fromId, setFromId] = useState<number | null>(null)
  const [intoId, setIntoId] = useState<number | null>(null)
  const [isMerging, setIsMerging] = useState(false)
  const [renameId, setRenameId] = useState<number | null>(null)
  const [renameName, setRenameName] = useState('')
  const [isRenaming, setIsRenaming] = useState(false)
  const [newHostName, setNewHostName] = useState('')
  const [isCreating, setIsCreating] = useState(false)
  const [deleteId, setDeleteId] = useState<number | null>(null)
  const [confirmingDelete, setConfirmingDelete] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const canMerge = fromId != null && intoId != null && fromId !== intoId && !isMerging
  const canRename = renameId != null && renameName.trim().length > 0 && !isRenaming
  const canCreate = newHostName.trim().length > 0 && !isCreating

  // Creates an empty host (§6.4), not attached to any source yet -- until
  // now a host only ever came into existence as a side effect of adding a
  // source (auto-named, or picked from `HostChoiceDto::New` in that same
  // flow). Appended locally rather than a full `listHosts()` refetch: the
  // backend already returns the new row, and `hosts` is otherwise only
  // mutated this same targeted way elsewhere (`reassignHost`).
  async function handleCreate() {
    const name = newHostName.trim()
    if (name === '') return
    setError(null)
    setIsCreating(true)
    try {
      const host = await createHost(name)
      setHosts([...hosts, host])
      setNewHostName('')
    } catch (e) {
      setError(String(e))
    } finally {
      setIsCreating(false)
    }
  }

  async function handleMerge() {
    if (fromId == null || intoId == null) return
    setError(null)
    setIsMerging(true)
    try {
      await mergeHosts(intoId, fromId)
      reassignHost(fromId, intoId)
      setFromId(null)
      setIntoId(null)
    } catch (e) {
      setError(String(e))
    } finally {
      setIsMerging(false)
    }
  }

  // The renamed host's own name is looked up from `hosts` wherever it's
  // displayed (`groupRootsByHost`, this modal's own selects) rather than
  // stored per tree node, so refreshing `hosts` alone -- no tree rebuild --
  // is enough to make the new name show up everywhere.
  async function handleRename() {
    if (renameId == null) return
    const name = renameName.trim()
    if (name === '') return
    setError(null)
    setIsRenaming(true)
    try {
      await renameHost(renameId, name)
      setHosts(await listHosts())
      setRenameId(null)
      setRenameName('')
    } catch (e) {
      setError(String(e))
    } finally {
      setIsRenaming(false)
    }
  }

  // The sources that go with a deleted host: its own top-level tree nodes
  // (each one's whole subtree goes too, which the warning says).
  const deleteHostObj = hosts.find((h) => h.id === deleteId) ?? null
  const deletedSources = addedSources.filter((n) => n.hostId === deleteId).map(nodeDisplayName)

  if (confirmingDelete && deleteHostObj) {
    return (
      <ConfirmDeleteModal
        heading={t('manageHostsModal.deleteConfirmHeading')}
        message={t('manageHostsModal.deleteConfirmMessage', { name: deleteHostObj.name })}
        warning={
          deletedSources.length > 0
            ? t('manageHostsModal.deleteSourcesWarning', { count: deletedSources.length })
            : undefined
        }
        items={deletedSources}
        confirmLabel={t('manageHostsModal.delete')}
        onCancel={() => setConfirmingDelete(false)}
        onConfirm={async () => {
          await withPurge(t('activity.delete', { name: deleteHostObj.name }), () =>
            removeHost(deleteHostObj.id),
          )
          setDeleteId(null)
          setConfirmingDelete(false)
        }}
      />
    )
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="ManageHostsModal" role="dialog" aria-modal="true">
        <h3>{t('manageHostsModal.heading')}</h3>

        <h4 className="modal-subheading">{t('manageHostsModal.createHeading')}</h4>
        <div className="settings-row">
          <input
            type="text"
            value={newHostName}
            placeholder={t('manageHostsModal.createPlaceholder')}
            onChange={(e) => setNewHostName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void handleCreate()
            }}
          />
          <button type="button" onClick={() => void handleCreate()} disabled={!canCreate}>
            {t('manageHostsModal.create')}
          </button>
        </div>

        {hosts.length === 0 ? (
          <p className="modal-note">{t('manageHostsModal.noHosts')}</p>
        ) : (
          <>
            <h4 className="modal-subheading">{t('manageHostsModal.renameHeading')}</h4>
            <div className="settings-row">
              <label htmlFor="rename-host">{t('manageHostsModal.renameLabel')}</label>
              <select
                id="rename-host"
                value={renameId ?? ''}
                onChange={(e) => {
                  const id = e.target.value ? Number(e.target.value) : null
                  setRenameId(id)
                  setRenameName(hosts.find((h) => h.id === id)?.name ?? '')
                }}
              >
                <option value="">{t('manageHostsModal.choosePlaceholder')}</option>
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name}
                  </option>
                ))}
              </select>
              {renameId != null && (
                <input
                  type="text"
                  value={renameName}
                  onChange={(e) => setRenameName(e.target.value)}
                  autoFocus
                />
              )}
              <button type="button" onClick={() => void handleRename()} disabled={!canRename}>
                {t('manageHostsModal.rename')}
              </button>
            </div>

            <h4 className="modal-subheading">{t('manageHostsModal.mergeHeading')}</h4>
            {hosts.length < 2 ? (
              <p className="modal-note">{t('manageHostsModal.needsTwoHosts')}</p>
            ) : (
              <div className="settings-row">
                <label htmlFor="merge-from">{t('manageHostsModal.fromLabel')}</label>
                <select
                  id="merge-from"
                  value={fromId ?? ''}
                  onChange={(e) => setFromId(e.target.value ? Number(e.target.value) : null)}
                >
                  <option value="">{t('manageHostsModal.choosePlaceholder')}</option>
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>
                      {h.name}
                    </option>
                  ))}
                </select>
                <label htmlFor="merge-into">{t('manageHostsModal.intoLabel')}</label>
                <select
                  id="merge-into"
                  value={intoId ?? ''}
                  onChange={(e) => setIntoId(e.target.value ? Number(e.target.value) : null)}
                >
                  <option value="">{t('manageHostsModal.choosePlaceholder')}</option>
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>
                      {h.name}
                    </option>
                  ))}
                </select>
                <button type="button" onClick={() => void handleMerge()} disabled={!canMerge}>
                  {t('manageHostsModal.merge')}
                </button>
              </div>
            )}

            <h4 className="modal-subheading">{t('manageHostsModal.deleteHeading')}</h4>
            <div className="settings-row">
              <label htmlFor="delete-host">{t('manageHostsModal.renameLabel')}</label>
              <select
                id="delete-host"
                value={deleteId ?? ''}
                onChange={(e) => setDeleteId(e.target.value ? Number(e.target.value) : null)}
              >
                <option value="">{t('manageHostsModal.choosePlaceholder')}</option>
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="modal-action-danger"
                onClick={() => setConfirmingDelete(true)}
                disabled={deleteId == null}
              >
                {t('manageHostsModal.deleteEllipsis')}
              </button>
            </div>
          </>
        )}

        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}

        <div className="modal-actions">
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
        </div>
      </div>
    </div>
  )
}
