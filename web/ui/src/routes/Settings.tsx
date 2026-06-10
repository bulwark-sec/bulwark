import { useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'

import { apiGet, apiPut, type ApiError } from '@/lib/api'
import { Button } from '@/components/ui/Button'
import { Card, CardTitle } from '@/components/ui/Card'
import { toast } from '@/components/ui/Toast'

type KeyState = {
  env: string
  label: string
  group: string
  secret: boolean
  set: boolean
  masked: string
}
type SettingsResponse = { keys: KeyState[] }

const GROUP_ORDER = ['Recon', 'OSINT', 'LLM']

const inputCls =
  'w-full rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-3 py-2 text-sm text-[var(--color-fg)] focus:border-[var(--color-accent)] focus:outline-none'

export default function Settings() {
  const qc = useQueryClient()
  const settingsQ = useQuery({
    queryKey: ['settings'],
    queryFn: () => apiGet<SettingsResponse>('/api/settings'),
  })
  const [edits, setEdits] = useState<Record<string, string>>({})

  const save = useMutation<SettingsResponse, ApiError, Record<string, string>>({
    mutationFn: (values) => apiPut<SettingsResponse>('/api/settings', { values }),
    onSuccess: (resp) => {
      qc.setQueryData(['settings'], resp)
      setEdits({})
      toast.success('Settings saved', {
        description: 'Keys are encrypted on disk and active immediately.',
      })
    },
    onError: (err) => {
      toast.error('Save failed', {
        description: err.message ?? 'check the values and retry',
      })
    },
  })

  const keys = settingsQ.data?.keys ?? []
  const prefill = (k: KeyState): string => (!k.secret && k.set ? k.masked : '')
  const valueFor = (k: KeyState): string => edits[k.env] ?? prefill(k)
  const dirty = Object.values(edits).some((v) => v.trim() !== '')

  const onSave = (): void => {
    // Send only non-empty edited fields — the backend treats empty = keep.
    const values: Record<string, string> = {}
    for (const [env, v] of Object.entries(edits)) {
      if (v.trim() !== '') values[env] = v
    }
    save.mutate(values)
  }

  const groups = GROUP_ORDER
    .map((group) => ({ group, items: keys.filter((k) => k.group === group) }))
    .filter((g) => g.items.length > 0)

  return (
    <div className="mx-auto max-w-2xl">
      <div className="mb-1 flex items-center gap-2">
        <KeyRound className="h-5 w-5 text-[var(--color-accent)]" />
        <h1 className="text-lg font-semibold text-[var(--color-fg)]">Settings — API keys</h1>
      </div>
      <p className="mb-5 text-sm text-[var(--color-muted)]">
        Saved encrypted on this machine and loaded automatically on every run — no more
        env vars. Leave a field blank to keep its current value; secrets are shown back only
        as their last 4 characters.
      </p>

      {settingsQ.isLoading ? (
        <div className="text-sm text-[var(--color-muted)]">Loading…</div>
      ) : (
        <div className="flex flex-col gap-4">
          {groups.map(({ group, items }) => (
            <Card key={group}>
              <CardTitle>{group}</CardTitle>
              {items.map((k) => (
                <Field key={k.env} label={k.label} hint={k.env}>
                  <input
                    type={k.secret ? 'password' : 'text'}
                    className={inputCls}
                    autoComplete="off"
                    placeholder={k.set ? (k.secret ? k.masked : '') : 'not set'}
                    value={valueFor(k)}
                    onChange={(e) =>
                      setEdits((p) => ({ ...p, [k.env]: e.target.value }))
                    }
                  />
                </Field>
              ))}
            </Card>
          ))}
          <div className="flex items-center justify-end gap-3">
            <span className="text-xs text-[var(--color-muted)]">
              {dirty ? 'Unsaved changes' : 'All saved'}
            </span>
            <Button
              variant="primary"
              onClick={onSave}
              loading={save.isPending}
              disabled={!dirty}
            >
              Save keys
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="mt-4 block first:mt-0">
      <span className="mb-1 flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-[var(--color-muted)]">
        {label}
        {hint && (
          <code className="font-mono text-[10px] normal-case text-[var(--color-muted)]/70">
            {hint}
          </code>
        )}
      </span>
      {children}
    </label>
  )
}
