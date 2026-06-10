// Tiny fetch wrapper for BULWARK's REST API.
// Knows how to surface pydantic validation errors (422 envelope:
// {"errors": [{"loc": ["budget"], "msg": "...", "type": "..."}]}) so
// callers can map them onto form fields.

export type ValidationError = {
  loc: (string | number)[]
  msg: string
  type: string
}

export type ApiError = {
  status: number
  errors?: ValidationError[]
  message?: string
}

export async function apiPost<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return handleResponse<T>(res)
}

export async function apiGet<T>(path: string): Promise<T> {
  const res = await fetch(path)
  return handleResponse<T>(res)
}

export async function apiPut<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return handleResponse<T>(res)
}

export async function apiUpload<T>(path: string, file: File): Promise<T> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(path, { method: 'POST', body: form })
  return handleResponse<T>(res)
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (res.ok) {
    return (await res.json()) as T
  }
  let payload: unknown = null
  try {
    payload = await res.json()
  } catch {
    // Body wasn't JSON — fall through and surface only the HTTP status.
  }
  throw {
    status: res.status,
    errors:
      payload && typeof payload === 'object' && 'errors' in payload
        ? (payload as { errors: ValidationError[] }).errors
        : undefined,
    message: res.statusText,
  } satisfies ApiError
}

export function fieldError(
  errors: ValidationError[] | undefined,
  field: string,
): string | undefined {
  if (!errors) return undefined
  const match = errors.find((e) => e.loc[e.loc.length - 1] === field)
  return match?.msg
}
