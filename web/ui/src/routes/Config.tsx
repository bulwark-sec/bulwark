import { useEffect, useRef, useState, type DragEvent, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import { motion } from 'framer-motion'
import { useQuery } from '@tanstack/react-query'
import {
  CheckCircle2,
  CircleAlert,
  FileText,
  Globe2,
  KeyRound,
  Loader2,
  Play,
  PlayCircle,
  RadioTower,
  ShieldCheck,
  Sparkles,
  Target,
  UploadCloud,
  Zap,
} from 'lucide-react'

import {
  apiGet, apiPost, apiUpload, fieldError,
  type ApiError, type ValidationError,
} from '@/lib/api'
import { useUiStore } from '@/lib/store'
import { Card, CardTitle } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { HelpIcon } from '@/components/ui/Tooltip'
import { toast } from '@/components/ui/Toast'
import { cn } from '@/lib/cn'

// ----- Docker preflight banner -----

/** Warns when the Docker daemon is unreachable, before the operator fills
 * the form. Docker is the one hard prerequisite (the sandbox runs in a
 * hardened Kali container). Polls every 5s until Docker comes up, then
 * disappears. */
function DockerStatusBanner() {
  const { data } = useQuery({
    queryKey: ['docker-status'],
    queryFn: () => apiGet<{ ok: boolean; reason: string }>('/api/util/docker-status'),
    refetchInterval: (q) => (q.state.data?.ok ? false : 5000),
  })
  if (!data || data.ok) return null
  return (
    <div
      role="alert"
      className="mb-5 flex items-start gap-2.5 rounded-lg border border-[var(--color-warning)]/40 bg-[var(--color-warning)]/10 px-3.5 py-2.5"
    >
      <CircleAlert className="mt-0.5 h-4 w-4 shrink-0 text-[var(--color-warning)]" />
      <div className="text-[12px] leading-relaxed">
        <span className="font-semibold text-[var(--color-fg)]">Docker unavailable.</span>{' '}
        <span className="text-[var(--color-muted)]">{data.reason}</span>
      </div>
    </div>
  )
}

// ----- Form state -----

type Provider = 'claude' | 'claude-code' | 'kimi-code' | 'kimi' | 'deepseek' | 'glm'

/** Models offered per provider in the /config dropdown. Backend default
 * is used when the user picks "" (auto). Adding a model here doesn't
 * require backend changes — the model string is passed through; the
 * cost guard's pricing table is the only place that needs the new SKU. */
const MODELS_BY_PROVIDER: Record<Provider, string[]> = {
  'claude':       ['claude-sonnet-4-6', 'claude-opus-4-8', 'claude-opus-4-7', 'claude-haiku-4-5'],
  'claude-code':  ['claude-sonnet-4-6', 'claude-opus-4-8', 'claude-opus-4-7', 'claude-haiku-4-5'],
  'kimi-code':    ['kimi-for-coding'],
  'kimi':         ['kimi-k2.6'],
  'deepseek':     ['deepseek-v4-pro', 'deepseek-v4-flash'],
  'glm':          ['glm-5.1', 'glm-4.7', 'glm-4.7-flashx', 'glm-4.5-air'],
}

/** Providers that authenticate via subscription OAuth instead of an
 * API key. The API key field is hidden / not required for these — the
 * backend reads ~/.claude/.credentials.json (written by `claude /login`)
 * and uses Bearer auth. */
const SUBSCRIPTION_PROVIDERS: ReadonlyArray<Provider> = ['claude-code']

type FormState = {
  target: string
  auth_pdf: string
  auth_pdf_sha256: string
  vpn_ovpn: string
  expected_ip: string
  budget: string
  stealth_profile: 'loud' | 'normal' | 'stealth' | 'paranoid'
  provider: Provider
  model: string
  api_key: string
  operator_task: string
  max_steps: string
}

const INITIAL: FormState = {
  target: '',
  auth_pdf: '',
  auth_pdf_sha256: '',
  vpn_ovpn: '',
  expected_ip: '',
  budget: '5.0',
  stealth_profile: 'stealth',
  provider: 'kimi-code',
  model: '',  // "" = backend chooses provider default
  api_key: '',
  operator_task: '',
  max_steps: '30',
}

type CanonicalScope = {
  engagement: { client: string; date: string }
  scope: { domains: string[]; ips: string[]; excluded: string[] }
  budget_usd: number
  stealth_profile: string
}

type StartResponse = { engagement_id: string; engagements_dir: string }

// ----- Presets -----

type Preset = {
  id: string
  label: string
  description: string
  icon: ReactNode
  apply: (form: FormState) => FormState
}

const PRESETS: Preset[] = [
  {
    id: 'htb-easy',
    label: 'HTB · Easy',
    description: 'Recon-heavy CTF box, low budget, stealth-off.',
    icon: <Target className="h-3.5 w-3.5" />,
    apply: (f) => ({
      ...f,
      budget: '3.0',
      max_steps: '40',
      stealth_profile: 'normal',
      operator_task:
        'Pwn this HackTheBox machine — find user.txt then root.txt. Enumerate broadly first, then exploit the highest-impact lead.',
    }),
  },
  {
    id: 'bug-bounty-web',
    label: 'Bug bounty · Web',
    description: 'External web app, stealth, deep enum, long budget.',
    icon: <Sparkles className="h-3.5 w-3.5" />,
    apply: (f) => ({
      ...f,
      budget: '15.0',
      max_steps: '80',
      stealth_profile: 'stealth',
      operator_task:
        'External web pentest under bug-bounty rules. Find one HIGH+ severity issue and document the chain to exploit it.',
    }),
  },
  {
    id: 'internal-audit',
    label: 'Internal · Audit',
    description: 'Loud is fine, deeper budget, broader scope.',
    icon: <ShieldCheck className="h-3.5 w-3.5" />,
    apply: (f) => ({
      ...f,
      budget: '25.0',
      max_steps: '120',
      stealth_profile: 'loud',
      operator_task:
        'Internal network audit. Enumerate hosts, services, AD posture. Catalogue all findings; chain low+medium into critical when possible.',
    }),
  },
]

// ----- Component -----

export default function ConfigPage() {
  const navigate = useNavigate()
  const setEngagementId = useUiStore((s) => s.setEngagementId)
  const clearEvents = useUiStore((s) => s.clearEvents)

  const [form, setForm] = useState<FormState>(INITIAL)
  const [errors, setErrors] = useState<ValidationError[] | undefined>()
  const [canonical, setCanonical] = useState<CanonicalScope | null>(null)
  const [submitting, setSubmitting] = useState<'validate' | 'start' | null>(null)
  const [uploading, setUploading] = useState(false)
  const [vpnUploading, setVpnUploading] = useState(false)
  const [detectingIp, setDetectingIp] = useState(false)
  const [pdfDragOver, setPdfDragOver] = useState(false)
  const autoDetectedOnce = useRef(false)

  const update = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  const detectExitIp = async () => {
    setDetectingIp(true)
    try {
      const { ip } = await apiGet<{ ip: string }>('/api/util/exit-ip')
      setForm((prev) => ({ ...prev, expected_ip: ip }))
    } catch {
      toast.warning('Could not detect exit IP', { description: 'Type it manually below.' })
    } finally {
      setDetectingIp(false)
    }
  }

  useEffect(() => {
    if (autoDetectedOnce.current || form.expected_ip) return
    autoDetectedOnce.current = true
    void detectExitIp()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const buildPayload = () => ({
    target: form.target,
    auth_pdf: form.auth_pdf,
    auth_pdf_sha256: form.auth_pdf_sha256,
    expected_ip: form.expected_ip,
    budget: parseFloat(form.budget),
    stealth_profile: form.stealth_profile,
    provider: form.provider,
    // Subscription providers ignore the api_key field; send empty so
    // the backend doesn't try to authenticate with a stale paste.
    api_key: SUBSCRIPTION_PROVIDERS.includes(form.provider) ? '' : form.api_key,
    // Empty model = let the backend pick the provider default.
    model: form.model || undefined,
    // Optional .ovpn path (uploaded). Absent = no VPN sidecar (local labs).
    vpn_ovpn: form.vpn_ovpn || undefined,
    operator_task: form.operator_task,
    max_steps: parseInt(form.max_steps, 10),
  })

  const acceptPdf = async (file: File | undefined) => {
    if (!file) return
    if (file.type !== 'application/pdf' && !file.name.toLowerCase().endsWith('.pdf')) {
      toast.error('Not a PDF', { description: file.name })
      return
    }
    // Empty / placeholder files (looking at you, the 0-byte auth.pdf in
    // the original repo zip) would surface as a cryptic 415 from the
    // backend's %PDF- magic check. Catch it here with a clearer message.
    if (file.size === 0) {
      toast.error('PDF is empty', {
        description: `${file.name} has 0 bytes — pick a real authorization PDF.`,
      })
      return
    }
    // Cheap client-side magic-bytes pre-check so the operator doesn't
    // round-trip to the backend for a file that obviously isn't a PDF.
    const head = new Uint8Array(await file.slice(0, 5).arrayBuffer())
    const headStr = String.fromCharCode(...head)
    if (headStr !== '%PDF-') {
      toast.error('Not a real PDF', {
        description: `${file.name} doesn't start with %PDF- — it may be corrupted or renamed.`,
      })
      return
    }
    setUploading(true)
    setErrors(undefined)
    try {
      const result = await apiUpload<{ path: string; sha256: string }>('/api/uploads/pdf', file)
      setForm((prev) => ({ ...prev, auth_pdf: result.path, auth_pdf_sha256: result.sha256 }))
      toast.success('Authorization PDF uploaded', { description: file.name })
    } catch (err) {
      const e = err as ApiError
      setErrors([{ loc: ['auth_pdf'], msg: e.message ?? 'upload failed', type: 'upload_error' }])
      toast.error('PDF upload failed', { description: e.message })
    } finally {
      setUploading(false)
    }
  }

  const onPdfDrop = (e: DragEvent<HTMLLabelElement>) => {
    e.preventDefault()
    setPdfDragOver(false)
    void acceptPdf(e.dataTransfer.files?.[0])
  }

  const acceptOvpn = async (file: File | undefined) => {
    if (!file) return
    if (!file.name.toLowerCase().endsWith('.ovpn')) {
      toast.error('Not a .ovpn file', { description: file.name })
      return
    }
    if (file.size === 0) {
      toast.error('VPN config is empty', { description: `${file.name} has 0 bytes.` })
      return
    }
    setVpnUploading(true)
    try {
      const result = await apiUpload<{ path: string }>('/api/uploads/ovpn', file)
      setForm((prev) => ({ ...prev, vpn_ovpn: result.path }))
      toast.success('VPN config uploaded', { description: file.name })
    } catch (err) {
      const e = err as ApiError
      toast.error('VPN upload failed', { description: e.message })
    } finally {
      setVpnUploading(false)
    }
  }

  const onValidate = async (e?: React.FormEvent) => {
    e?.preventDefault()
    setSubmitting('validate')
    setErrors(undefined)
    setCanonical(null)
    try {
      const result = await apiPost<CanonicalScope>('/api/engagements', buildPayload())
      setCanonical(result)
      toast.success('Scope is valid', { description: `${result.scope.domains.length + result.scope.ips.length} target(s) in scope` })
    } catch (err) {
      const e = err as ApiError
      setErrors(e.errors ?? [{ loc: ['_'], msg: e.message ?? 'request failed', type: 'unknown' }])
      toast.error('Scope validation failed', { description: e.message })
    } finally {
      setSubmitting(null)
    }
  }

  const onStart = async () => {
    setSubmitting('start')
    setErrors(undefined)
    setCanonical(null)
    try {
      const result = await apiPost<StartResponse>('/api/engagements/start', buildPayload())
      clearEvents()
      setEngagementId(result.engagement_id)
      toast.success('Engagement spawned', { description: result.engagement_id.slice(0, 16) })
      navigate('/run')
    } catch (err) {
      const e = err as ApiError
      setErrors(e.errors ?? [{ loc: ['_'], msg: e.message ?? 'start failed', type: 'unknown' }])
      toast.error('Failed to start engagement', { description: e.message })
    } finally {
      setSubmitting(null)
    }
  }

  const onStartDemo = async () => {
    setSubmitting('start')
    try {
      const result = await apiPost<StartResponse>('/api/engagements/demo', {})
      clearEvents()
      setEngagementId(result.engagement_id)
      toast.info('Demo engagement spawned', { description: 'Scripted replay — no Docker, no LLM.' })
      navigate('/run')
    } catch (err) {
      const e = err as ApiError
      toast.error('Failed to start demo', { description: e.message })
    } finally {
      setSubmitting(null)
    }
  }

  const applyPreset = (preset: Preset) => {
    setForm((prev) => preset.apply(prev))
    toast.info(`Preset applied: ${preset.label}`, { description: preset.description, duration: 2500 })
  }

  const formError = errors?.find((e) => e.loc[0] === '_')

  // ---------- Render ----------

  return (
    <div className="mx-auto min-h-full max-w-[1500px] pb-24">
      <div className="grid min-h-full lg:grid-cols-[minmax(320px,380px)_1fr]">
        {/* ───────────── Briefing rail — the page's identity anchor.
            Display title + 3-step checklist + live preflight readout. */}
        <motion.aside
          initial={{ opacity: 0, x: -8 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.3, ease: 'easeOut' }}
          className="hidden flex-col border-r border-[var(--color-border)] py-10 pr-8 lg:flex"
        >
          <div>
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.22em] text-[var(--color-muted)]">
              <span className="text-[var(--color-accent)]">●</span>
              <span>Step 1 of 3</span>
            </div>
            <h1 className="mt-6 text-[clamp(2.5rem,3.6vw,4rem)] font-bold leading-[0.95] tracking-[-0.04em]">
              Configure
              <br />
              <span className="text-[var(--color-accent)]">engagement</span>
            </h1>
            <p className="mt-5 max-w-xs text-[13.5px] leading-relaxed text-[var(--color-muted)]">
              Set the target, the authorization, and the LLM.
              <span className="text-[var(--color-fg)]"> Validate,</span> then spawn.
            </p>
          </div>

          {/* 3-step checklist — what the operator will do, in plain language */}
          <ol className="mt-10 space-y-3">
            <Step
              n="1"
              title="Define scope"
              body="Target + authorization PDF + egress IP"
              done={!!(form.target && form.auth_pdf_sha256)}
            />
            <Step
              n="2"
              title="Choose provider"
              body="LLM, model, and budget"
              done={!!(form.provider && form.budget)}
            />
            <Step
              n="3"
              title="Validate & start"
              body="EgressGuard checks, then agent spawns"
              done={!!canonical}
            />
          </ol>

          {/* Preflight — live readout of the values that matter for safety */}
          <div className="mt-10">
            <div className="mb-2.5 font-mono text-[10px] uppercase tracking-[0.22em] text-[var(--color-muted)]">
              Preflight
            </div>
            <div className="surface-muted overflow-hidden">
              <HeroStat label="Egress IP" value={form.expected_ip || '—'} mono />
              <HeroStat label="Profile" value={form.stealth_profile} />
              <HeroStat label="Budget" value={`$${form.budget || '0'}`} mono />
              <HeroStat label="Max steps" value={form.max_steps || '—'} mono />
            </div>
            <div className="mt-2 text-[10.5px] text-[var(--color-muted)]">
              <ShieldCheck className="mr-1 inline h-3 w-3 text-[var(--color-success)]" />
              EgressGuard matches → run passes
            </div>
          </div>

          {/* Keyboard shortcuts hint */}
          <div className="mt-auto pt-8">
            <div className="font-mono text-[10px] uppercase tracking-[0.22em] text-[var(--color-muted)]">
              Shortcuts
            </div>
            <div className="mt-2 space-y-1.5 text-[11px] text-[var(--color-fg)]">
              <KbdHint keys={['⌘', 'K']} label="command palette" />
              <KbdHint keys={['⌘', '↵']} label="validate scope" />
              <KbdHint keys={['⌘', 'D']} label="try a demo" />
            </div>
          </div>
        </motion.aside>

        {/* ───────────── Form column ───────────── */}
        <div className="min-w-0 py-12 lg:pl-10">
      <DockerStatusBanner />

      {/* Preset row */}
      <div className="mb-5 grid grid-cols-1 gap-3 md:grid-cols-3">
        {PRESETS.map((p, i) => {
          const applied = p.apply(INITIAL)
          return (
            <motion.button
              key={p.id}
              type="button"
              onClick={() => applyPreset(p)}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.2, delay: 0.04 * i }}
              whileHover={{ y: -2 }}
              whileTap={{ scale: 0.98 }}
              className="group surface p-3.5 text-left transition-[border-color] duration-200 hover:border-[var(--color-border-strong)]"
            >
              <div className="flex items-center gap-2 text-[13px] font-medium tracking-[-0.02em] text-[var(--color-fg)]">
                <span className="text-[var(--color-muted)]">{p.icon}</span>
                {p.label}
              </div>
              <div className="mt-1 text-[11px] leading-relaxed text-[var(--color-muted)]">{p.description}</div>
              <div className="mt-2.5 flex flex-wrap gap-1">
                {[`$${applied.budget}`, `${applied.max_steps} steps`, applied.stealth_profile].map((chip) => (
                  <span
                    key={chip}
                    className="rounded bg-[var(--color-bg)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--color-muted)]"
                  >
                    {chip}
                  </span>
                ))}
              </div>
            </motion.button>
          )
        })}
      </div>

      <form onSubmit={onValidate} className="space-y-4">
        {/* Two-column on wide screens: Scope | Provider & task. items-start
            keeps each card at its natural height (Scope is taller — PDF
            dropzone). Collapses to a single column below lg. */}
        <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
        {/* ---- SCOPE ---- */}
        <Card>
          <CardTitle icon={<Target className="h-3.5 w-3.5" />} className="border-b border-[var(--color-border)] pb-2.5">
            <span>Scope</span>
            <span className="ml-auto font-mono text-[10px] font-normal text-[var(--color-muted)]">
              what &amp; who
            </span>
          </CardTitle>

          <Section num="01" title="Target" body="IP / domain">
            <Field
              label="Target IP or domain"
              help="Single host or domain. Subdomain coverage is decided by the agent during recon (footprint → amass → nmap)."
              error={fieldError(errors, 'target')}
              accent
            >
              <input
                type="text"
                value={form.target}
                onChange={(e) => update('target', e.target.value)}
                placeholder="10.10.10.42 or juice-shop.htb"
                className={cn(inputCls, 'font-mono')}
              />
            </Field>
          </Section>

          <Section num="02" title="Authorization" body="required">
            <Field
              label="Authorization PDF"
              help="Your written engagement authorization. Hashed (SHA-256) and pinned in the audit log so the run is provably in-scope."
              error={fieldError(errors, 'auth_pdf')}
            >
              <label
                onDragOver={(e) => { e.preventDefault(); setPdfDragOver(true) }}
                onDragLeave={() => setPdfDragOver(false)}
                onDrop={onPdfDrop}
                className={cn(
                  'flex cursor-pointer flex-col items-center justify-center gap-1 rounded-lg border border-dashed py-6 text-center transition-[border-color,background-color]',
                  pdfDragOver
                    ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/5'
                    : form.auth_pdf
                      ? 'border-emerald-600/40 bg-emerald-500/5'
                      : 'border-[var(--color-border)] bg-[var(--color-panel)]/40 hover:border-[var(--color-accent)]/40',
                )}
              >
                {/* No `accept` filter: WebKitGTK's file picker greys out
                    PDFs whose MIME isn't detected (common with locally
                    produced files). We validate in acceptPdf() instead.
                    onClick clears the input value so selecting the SAME
                    file twice (after a failed upload) still re-fires
                    onChange — otherwise the browser deduplicates by
                    unchanged value and the operator has to rename. */}
                <input
                  type="file"
                  disabled={uploading}
                  onClick={(e) => { (e.currentTarget as HTMLInputElement).value = '' }}
                  onChange={(e) => acceptPdf(e.target.files?.[0])}
                  className="hidden"
                />
                {uploading ? (
                  <>
                    <Loader2 className="h-5 w-5 animate-spin text-[var(--color-accent)]" />
                    <span className="text-xs text-[var(--color-muted)]">uploading…</span>
                  </>
                ) : form.auth_pdf ? (
                  <>
                    <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                    <div className="text-xs font-semibold text-[var(--color-fg)]">PDF attached</div>
                    <div className="font-mono text-[10px] text-[var(--color-muted)] break-all max-w-md">{form.auth_pdf}</div>
                    <div className="font-mono text-[10px] text-[var(--color-muted)]">
                      sha256: {form.auth_pdf_sha256.slice(0, 16)}…
                    </div>
                  </>
                ) : (
                  <>
                    <UploadCloud className="h-6 w-6 text-[var(--color-muted)]" />
                    <div className="text-xs font-semibold">Drop your authorization PDF here</div>
                    <div className="text-[10px] text-[var(--color-muted)]">or click to browse</div>
                  </>
                )}
              </label>
            </Field>
          </Section>

          <Section num="03" title="Egress" body="EgressGuard">
            <Field
              label="Expected egress IP"
              help="The public IP the engagement will exit from. The EgressGuard inside the sandbox kills the run if reality drifts — VPN drops, NAT flaps, etc."
              error={fieldError(errors, 'expected_ip')}
            >
              <div className="flex gap-2">
                <input
                  type="text"
                  value={form.expected_ip}
                  onChange={(e) => update('expected_ip', e.target.value)}
                  placeholder={detectingIp ? 'detecting…' : '203.0.113.1'}
                  className={cn(inputCls, 'font-mono')}
                />
                <Button
                  variant="secondary"
                  size="md"
                  onClick={detectExitIp}
                  disabled={detectingIp}
                  loading={detectingIp}
                  leftIcon={!detectingIp && <RadioTower className="h-3.5 w-3.5" />}
                  className="shrink-0"
                >
                  Detect
                </Button>
              </div>
            </Field>

            <Field
              label="VPN config (.ovpn) — optional"
              help="For HTB / pentest: the sandbox joins this VPN so the target can connect back (reverse shells, NTLM capture, OOB). Leave empty for local Docker-lab targets. Disconnect any other client on the same .ovpn first."
              icon={<RadioTower className="h-3 w-3 text-[var(--color-muted)]" />}
            >
              <label
                className={cn(
                  inputCls,
                  'flex cursor-pointer items-center justify-between gap-2',
                  form.vpn_ovpn && 'border-emerald-600/40',
                )}
              >
                <span
                  className={cn(
                    'truncate text-xs',
                    form.vpn_ovpn ? 'text-[var(--color-fg)]' : 'text-[var(--color-muted)]',
                  )}
                >
                  {vpnUploading
                    ? 'uploading…'
                    : form.vpn_ovpn
                      ? form.vpn_ovpn.split('/').pop()
                      : 'No file — click to attach a .ovpn'}
                </span>
                {form.vpn_ovpn ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                ) : (
                  <UploadCloud className="h-4 w-4 shrink-0 text-[var(--color-muted)]" />
                )}
                <input
                  type="file"
                  accept=".ovpn"
                  disabled={vpnUploading}
                  onClick={(e) => { (e.currentTarget as HTMLInputElement).value = '' }}
                  onChange={(e) => acceptOvpn(e.target.files?.[0])}
                  className="hidden"
                />
              </label>
            </Field>
          </Section>

          <Section num="04" title="Limits" body="cost & speed">
            <div className="grid grid-cols-2 gap-4">
              <Field
                label="Budget (USD)"
                help="Hard cap. The CostGuard inside the agent kills the run before going over — you can resume later from /vault."
                error={fieldError(errors, 'budget_usd')}
                mono
              >
                <input
                  type="number"
                  step="0.5"
                  min="0"
                  value={form.budget}
                  onChange={(e) => update('budget', e.target.value)}
                  className={cn(inputCls, 'font-mono')}
                />
              </Field>

              <Field
                label="Stealth profile"
                help="loud = noisy + parallel · normal = balanced · stealth = low rate + jitter · paranoid = whisper mode (Tor-friendly)."
                error={fieldError(errors, 'stealth_profile')}
              >
                <select
                  value={form.stealth_profile}
                  onChange={(e) => update('stealth_profile', e.target.value as FormState['stealth_profile'])}
                  className={inputCls}
                >
                  <option value="loud">loud</option>
                  <option value="normal">normal</option>
                  <option value="stealth">stealth</option>
                  <option value="paranoid">paranoid</option>
                </select>
              </Field>
            </div>
          </Section>
        </Card>

        {/* ---- PROVIDER / TASK ---- */}
        <Card>
          <CardTitle icon={<Zap className="h-3.5 w-3.5" />} className="border-b border-[var(--color-border)] pb-2.5">
            <span>Provider &amp; task</span>
            <span className="ml-auto font-mono text-[10px] font-normal text-[var(--color-muted)]">
              who thinks + what
            </span>
          </CardTitle>

          <Section num="05" title="LLM" body="provider + model">
            <div className="grid grid-cols-2 gap-4">
              <Field
                label="LLM provider"
                help={
                  form.provider === 'claude-code'
                    ? 'claude-code uses your Claude Pro/Max subscription via OAuth — needs `claude /login` done once on this machine.'
                    : 'claude = Anthropic API · claude-code = Pro/Max subscription · kimi-code = Moonshot K2 · deepseek / glm = budget-friendly.'
                }
                error={fieldError(errors, 'provider')}
              >
                <select
                  value={form.provider}
                  onChange={(e) => {
                    const next = e.target.value as Provider
                    // Switching providers blanks the model dropdown so the
                    // backend's per-provider default kicks in. Otherwise
                    // 'claude-sonnet-4-6' would leak into a deepseek call.
                    setForm((f) => ({ ...f, provider: next, model: '' }))
                  }}
                  className={inputCls}
                >
                  <option value="claude">claude (API key)</option>
                  <option value="claude-code">claude-code (Pro/Max subscription)</option>
                  <option value="kimi-code">kimi-code</option>
                  <option value="kimi">kimi</option>
                  <option value="deepseek">deepseek</option>
                  <option value="glm">glm</option>
                </select>
              </Field>

              <Field
                label="Model"
                help="Leave empty for the provider default. Models update when you change provider."
                error={fieldError(errors, 'model')}
                mono
              >
                <select
                  value={form.model}
                  onChange={(e) => update('model', e.target.value)}
                  className={inputCls}
                >
                  <option value="">(provider default)</option>
                  {(MODELS_BY_PROVIDER[form.provider] ?? []).map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
              </Field>
            </div>

            {SUBSCRIPTION_PROVIDERS.includes(form.provider) ? (
              <div className="mt-4 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] p-3 text-[12px] text-[var(--color-muted)]">
                <div className="mb-1 flex items-center gap-2 text-[var(--color-fg)]">
                  <KeyRound className="h-3 w-3" />
                  <span className="font-semibold">Subscription auth — no API key needed</span>
                </div>
                BULWARK reads OAuth credentials from <code className="font-mono text-[11px]">~/.claude/.credentials.json</code>.
                If you haven't yet, run <code className="font-mono text-[11px]">claude /login</code> once on this machine.
                Engagements bill against your Pro/Max plan, not per-token API.
              </div>
            ) : (
              <Field
                label="API key"
                help="Pasted only into this session; never persisted to the vault. Per-provider."
                icon={<KeyRound className="h-3 w-3 text-[var(--color-muted)]" />}
                error={fieldError(errors, 'api_key')}
                mono
              >
                <input
                  type="password"
                  value={form.api_key}
                  onChange={(e) => update('api_key', e.target.value)}
                  placeholder="sk-…"
                  className={cn(inputCls, 'font-mono')}
                />
              </Field>
            )}

            <Field
              label="Max steps"
              help="Hard step cap for the ReAct loop. ~30 = small box, ~80 = web bug bounty, 120+ = internal audit."
              error={fieldError(errors, 'max_steps')}
              mono
            >
              <input
                type="number"
                min="1"
                value={form.max_steps}
                onChange={(e) => update('max_steps', e.target.value)}
                className={cn(inputCls, 'font-mono')}
              />
            </Field>
          </Section>

          <Section num="06" title="Mission" body="operator task">
            <Field
              label="Operator task"
              help="One-paragraph mission brief. The agent reads it at the start of every iteration. Be specific: target type, engagement scope, what 'success' looks like."
              icon={<FileText className="h-3 w-3 text-[var(--color-muted)]" />}
              error={fieldError(errors, 'operator_task')}
            >
              <textarea
                value={form.operator_task}
                onChange={(e) => update('operator_task', e.target.value)}
                placeholder="Perform an unauthenticated web audit against the Juice Shop instance. Find a foothold, escalate, and document the path to root."
                rows={6}
                className={cn(inputCls, 'font-mono leading-relaxed')}
              />
            </Field>
          </Section>
        </Card>
        </div>

        {formError && (
          <motion.div
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            className="flex items-start gap-2 rounded-lg border border-red-500/60 bg-red-500/10 p-3 text-sm text-red-700 dark:border-red-700/60 dark:bg-red-950/40 dark:text-red-200"
          >
            <CircleAlert className="mt-0.5 h-4 w-4 shrink-0" />
            <div>{formError.msg}</div>
          </motion.div>
        )}
      </form>

      {canonical && (
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.2 }}
        >
          <Card accent className="mt-5">
            <div className="mb-2 flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              <div className="text-sm font-semibold text-emerald-700 dark:text-emerald-300">Scope validated</div>
              <Badge tone="success">${canonical.budget_usd.toFixed(2)}</Badge>
              <Badge tone="info">{canonical.stealth_profile}</Badge>
            </div>
            <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-3">
              <ScopeAxis label="Domains" values={canonical.scope.domains} icon={<Globe2 className="h-3 w-3" />} />
              <ScopeAxis label="IPs" values={canonical.scope.ips} />
              <ScopeAxis label="Excluded" values={canonical.scope.excluded} />
            </div>
          </Card>
        </motion.div>
      )}
        </div>{/* /form column */}
      </div>{/* /briefing grid */}

      {/* Sticky action bar */}
      <div className="action-dock fixed inset-x-0 bottom-0 z-20">
        <div className="mx-auto flex max-w-[1500px] items-center justify-between gap-3 px-6 py-3">
          <div className="flex items-center gap-3 text-[11px] text-[var(--color-muted)]">
            <span>
              {form.target ? (
                <>target <span className="font-mono text-[var(--color-fg)]">{form.target}</span></>
              ) : (
                <>fill the target then validate</>
              )}
            </span>
            <span className="text-[var(--color-border)]">·</span>
            <button
              type="button"
              onClick={onStartDemo}
              disabled={!!submitting}
              className="inline-flex items-center gap-1 rounded text-[11px] text-[var(--color-muted)] underline-offset-2 transition-colors hover:text-[var(--color-accent)] hover:underline disabled:opacity-50"
            >
              <PlayCircle className="h-3 w-3" />
              or try a demo
            </button>
          </div>
          <div className="flex gap-3">
            <Button
              variant="secondary"
              type="submit"
              loading={submitting === 'validate'}
              disabled={!!submitting}
              onClick={() => onValidate()}
              leftIcon={<ShieldCheck className="h-4 w-4" />}
            >
              Validate scope
            </Button>
            <Button
              variant="primary"
              loading={submitting === 'start'}
              disabled={!!submitting}
              onClick={onStart}
              leftIcon={<Play className="h-4 w-4" />}
            >
              Start engagement
            </Button>
          </div>
        </div>
      </div>
    </div>
  )
}

// ----- subcomponents -----

const inputCls =
  'w-full rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-3 py-2 text-sm text-[var(--color-fg)] focus:border-[var(--color-accent)] focus:outline-none'

/** One line of the briefing rail's preflight readout — label left, value
 * right, a hairline leader between. Mirrors live form state so the rail
 * reads as a pre-launch checklist. */
function HeroStat({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between border-b border-[var(--color-border)] px-3 py-2 last:border-b-0">
      <span className="text-[10.5px] uppercase tracking-[0.10em] text-[var(--color-muted)]">
        {label}
      </span>
      <span
        className={cn(
          'text-[12.5px] font-medium text-[var(--color-fg)]',
          mono && 'font-mono',
        )}
      >
        {value}
      </span>
    </div>
  )
}

function Step({
  n,
  title,
  body,
  done,
}: {
  n: string
  title: string
  body: string
  done: boolean
}) {
  return (
    <li
      className={cn(
        'flex items-start gap-3 rounded-md border px-3 py-2.5 transition-colors',
        done
          ? 'border-[var(--color-success)]/30 bg-[var(--color-success)]/5'
          : 'border-[var(--color-border)] bg-[var(--color-panel-2)]/40',
      )}
    >
      <span
        aria-hidden
        className={cn(
          'mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[10px] font-semibold',
          done
            ? 'bg-[var(--color-success)] text-white'
            : 'border border-[var(--color-border-strong)] text-[var(--color-muted)]',
        )}
      >
        {done ? '✓' : n}
      </span>
      <div className="min-w-0">
        <div className="text-[12.5px] font-medium text-[var(--color-fg)]">{title}</div>
        <div className="mt-0.5 text-[10.5px] leading-snug text-[var(--color-muted)]">
          {body}
        </div>
      </div>
    </li>
  )
}

function KbdHint({ keys, label }: { keys: string[]; label: string }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="text-[var(--color-muted)]">{label}</span>
      <span className="flex items-center gap-0.5">
        {keys.map((k, i) => (
          <kbd
            key={i}
            className="rounded border border-[var(--color-border-strong)] bg-[var(--color-panel-2)] px-1.5 py-px font-mono text-[10px] text-[var(--color-fg)]"
          >
            {k}
          </kbd>
        ))}
      </span>
    </div>
  )
}

function Field({
  label, help, error, icon, children, accent, mono,
}: {
  label: string
  help?: string
  error?: string
  icon?: ReactNode
  children: ReactNode
  accent?: boolean
  /** Visual hint only — the *input* (input/select) class already
   * applies the font-mono. We accept the prop so call sites can
   * declare intent at the Field level too. */
  mono?: boolean
}) {
  // `mono` is a documentation/intent flag at the Field level; the
  // concrete input controls below already opt into `font-mono` via the
  // shared inputCls helper, so we just consume the prop here to keep
  // the strict-TS no-unused-vars check happy.
  void mono
  return (
    <label className="mt-4 block first:mt-0">
      <span className="mb-1.5 flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-[0.10em]">
        <span className={cn(accent && 'text-[var(--color-accent)]')}>{label}</span>
        {icon}
        {help && <HelpIcon content={help} />}
      </span>
      {children}
      {error && (
        <span className="mt-1 flex items-center gap-1 text-xs text-red-400">
          <CircleAlert className="h-3 w-3" />
          {error}
        </span>
      )}
    </label>
  )
}

function Section({
  num,
  title,
  body,
  children,
}: {
  num: string
  title: string
  body: string
  children: ReactNode
}) {
  return (
    <section className="mb-7 last:mb-0">
      <div className="mb-3 flex items-baseline gap-3">
        <span className="font-mono text-[11px] font-semibold text-[var(--color-accent)]">
          {num}
        </span>
        <h3 className="text-[12.5px] font-semibold tracking-tight text-[var(--color-fg)]">
          {title}
        </h3>
        <span aria-hidden className="h-px flex-1 bg-[var(--color-border)]" />
        <span className="font-mono text-[10.5px] text-[var(--color-muted)]">
          {body}
        </span>
      </div>
      {children}
    </section>
  )
}

function ScopeAxis({ label, values, icon }: { label: string; values: string[]; icon?: ReactNode }) {
  return (
    <div className="rounded border border-[var(--color-border)] bg-[var(--color-panel)] p-2.5">
      <div className="mb-1 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)]">
        {icon}{label}
      </div>
      {values.length === 0 ? (
        <div className="text-[11px] text-[var(--color-muted)]">none</div>
      ) : (
        <div className="flex flex-wrap gap-1">
          {values.map((v) => (
            <span key={v} className="rounded bg-[var(--color-bg)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--color-fg)]">
              {v}
            </span>
          ))}
        </div>
      )}
    </div>
  )
}
